"""Concurrent append-only logbook persistence and amendment-aware reading."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

from pydantic import ValidationError

from drystone.core.evidence import CollectionStatus
from drystone.core.locks import acquire_file_lock

from .citations import ArtefactCitation, Citation, CitationCheck, SnapshotCitation, check_citation
from .models import (
    ENTRY_ADAPTER,
    Amendment,
    AttackPath,
    ClientRequest,
    Discrepancy,
    EntryType,
    Finding,
    FindingDisposition,
    FindingEdit,
    FindingRevalidated,
    FindingToRevalidate,
    Hypothesis,
    ItemReviewed,
    Judgement,
    LegacyAttackPath,
    LogbookError,
    LogEntry,
    Note,
    ProposedFinding,
    ReviewQuestion,
    SensitivityValue,
    StoreKey,
)

LOCK_TIMEOUT_SECONDS = 10.0
LOCK_RETRY_SECONDS = 0.05


@dataclass(frozen=True)
class LineProblem:
    """A problem at a one-based physical line number in the JSONL file."""

    line: int
    reason: str


@dataclass(frozen=True)
class CurrentEntry:
    entry: LogEntry
    retracted: bool = False
    amendment_ids: tuple[str, ...] = ()
    reevaluate: bool = False


@dataclass(frozen=True)
class FindingState:
    proposal: ProposedFinding
    accepted: Finding | None = None
    discard: FindingDisposition | None = None
    last_edit: FindingEdit | None = None
    snapshot_mark: FindingToRevalidate | None = None
    revalidation: FindingRevalidated | None = None
    correction_pending: bool = False

    @property
    def needs_revalidation(self) -> bool:
        return self.discard is None and (self.snapshot_mark is not None or self.correction_pending)

    @property
    def citation_entry(self) -> Finding | ProposedFinding | FindingRevalidated:
        entry = self.accepted or self.proposal
        if self.revalidation is not None and self.revalidation.seq > entry.seq:
            return self.revalidation
        return entry

    @property
    def undecided(self) -> bool:
        return self.accepted is None and self.discard is None


@dataclass(frozen=True)
class ClientQuestionState:
    request: ClientRequest | ReviewQuestion
    answer: Note | None = None

    @property
    def is_open(self) -> bool:
        return self.answer is None and not self.request.answer.strip()


@dataclass(frozen=True)
class SensitivityDeclaration:
    sensitive: SensitivityValue
    source: str
    note_id: str
    note_seq: int

    @property
    def is_sensitive(self) -> bool:
        return self.sensitive == "yes"


@dataclass(frozen=True)
class LogbookView:
    entries: tuple[LogEntry, ...]
    problems: tuple[LineProblem, ...]
    current: tuple[CurrentEntry, ...]

    def by_id(self, entry_id: str) -> CurrentEntry | None:
        return next((item for item in self.current if item.entry.id == entry_id), None)

    def by_type(self, entry_type: str) -> tuple[CurrentEntry, ...]:
        return tuple(item for item in self.current if item.entry.type == entry_type)

    def findings(self) -> dict[str, FindingState]:
        """Project the current states of tracked findings in proposal order."""
        findings: dict[str, FindingState] = {}
        for item in self.current:
            entry = item.entry
            if isinstance(entry, ProposedFinding):
                findings.setdefault(entry.finding_id, FindingState(entry))
            elif isinstance(entry, Finding) and entry.finding_id is not None:
                state = findings.get(entry.finding_id)
                if state is not None and state.undecided and _same_scope(state, entry):
                    findings[entry.finding_id] = replace(state, accepted=entry)
            elif isinstance(entry, FindingDisposition):
                state = findings.get(entry.finding_id)
                if state is not None and state.accepted is None:
                    discard = entry if entry.type == EntryType.finding_discarded else None
                    findings[entry.finding_id] = replace(state, discard=discard)
            elif isinstance(entry, FindingEdit):
                state = findings.get(entry.finding_id)
                if state is not None and state.accepted is not None:
                    findings[entry.finding_id] = replace(state, last_edit=entry)
            elif isinstance(entry, FindingToRevalidate):
                state = findings.get(entry.finding_id)
                if state is not None:
                    findings[entry.finding_id] = replace(state, snapshot_mark=entry)
            elif isinstance(entry, FindingRevalidated):
                state = findings.get(entry.finding_id)
                if state is not None and state.discard is None:
                    findings[entry.finding_id] = replace(
                        state, snapshot_mark=None, revalidation=entry
                    )
        return _mark_corrected_findings(self, findings)

    def client_questions(self) -> dict[str, ClientQuestionState]:
        """Project active questions and their answers without rewriting either entry."""
        questions: dict[str, ClientQuestionState] = {}
        for row in self.current:
            if row.retracted:
                continue
            entry = row.entry
            if isinstance(entry, (ClientRequest, ReviewQuestion)):
                questions[entry.id] = ClientQuestionState(entry)
            elif isinstance(entry, Note) and entry.client_request_id is not None:
                state = questions.get(entry.client_request_id)
                if state is not None and state.is_open:
                    questions[state.request.id] = ClientQuestionState(state.request, entry)
        return questions

    def sensitivity_declarations(self) -> dict[StoreKey, SensitivityDeclaration]:
        """Return the latest active typed answer per exact inventory identity.

        Compare answer sequence numbers, not question order. An unknown bucket region is
        literal, never a wildcard. Use ``is_sensitive`` for affirmative scope only.
        """
        declarations: dict[StoreKey, SensitivityDeclaration] = {}
        for state in self.client_questions().values():
            answer = state.answer
            if answer is None or answer.sensitivity is None or answer.client_answer_source is None:
                continue
            key = answer.sensitivity.store.key
            if key not in declarations or answer.seq > declarations[key].note_seq:
                declarations[key] = SensitivityDeclaration(
                    answer.sensitivity.sensitive, answer.client_answer_source, answer.id, answer.seq
                )
        return declarations


def _mark_corrected_findings(
    view: LogbookView, findings: dict[str, FindingState]
) -> dict[str, FindingState]:
    amendments = {entry.id: entry.seq for entry in view.entries if isinstance(entry, Amendment)}
    latest_change: dict[str, int] = {}
    for row in view.current:
        entry = row.entry
        if row.amendment_ids:
            # Only valid, applied amendments appear in a current row's history.
            latest_change[entry.id] = max(
                latest_change.get(entry.id, 0), amendments[row.amendment_ids[-1]]
            )
        if isinstance(entry, Discrepancy) and entry.target_id is not None:
            latest_change[entry.target_id] = max(latest_change.get(entry.target_id, 0), entry.seq)
    if not latest_change:
        return findings
    by_id = {row.entry.id: row for row in view.current}
    for finding_id, state in findings.items():
        since = (state.revalidation or state.proposal).seq
        links = set(state.proposal.depends_on)
        if state.accepted is not None:
            links.update(state.accepted.depends_on)
        seen: set[str] = set()
        while links:
            dependency = links.pop()
            seen.add(dependency)
            if latest_change.get(dependency, 0) > since:
                findings[finding_id] = replace(state, correction_pending=True)
                break
            if (row := by_id.get(dependency)) is not None:
                links.update(set(getattr(row.entry, "depends_on", ())) - seen)
    return findings


def _same_scope(state: FindingState, finding: Finding) -> bool:
    proposal = state.proposal
    return (proposal.phase_id, proposal.item_id) == (finding.phase_id, finding.item_id)


def _last_finding_number(view: LogbookView) -> int:
    # Count from historical rows, not pending proposals. Called under the append lock.
    return max(
        (int(entry.finding_id[2:]) for entry in view.entries if isinstance(entry, ProposedFinding)),
        default=0,
    )


def _finding_metadata(view: LogbookView, payload: Mapping[str, object]) -> dict[str, object]:
    if payload.get("type") != "proposed_finding":
        return {}
    if "finding_id" in payload:
        raise LogbookError("proposed finding id is writer-owned")
    return {"finding_id": f"H-{_last_finding_number(view) + 1}"}


def _check_finding_link(view: LogbookView, entry: LogEntry) -> None:
    if (
        not isinstance(
            entry,
            (Finding, FindingDisposition, FindingEdit, FindingToRevalidate, FindingRevalidated),
        )
        or entry.finding_id is None
    ):
        return
    state = view.findings().get(entry.finding_id)
    if state is None:
        raise LogbookError("finding operation has no proposed finding")
    if isinstance(entry, FindingToRevalidate):
        if state.snapshot_mark is not None:
            raise LogbookError("finding already has a snapshot revalidation mark")
        return
    if isinstance(entry, FindingRevalidated):
        if not state.needs_revalidation:
            raise LogbookError("finding is not awaiting revalidation")
        return
    if isinstance(entry, FindingEdit):
        if state.accepted is None:
            raise LogbookError("only an accepted finding can be edited")
        if all(getattr(state.accepted, key) == value for key, value in entry.changes().items()):
            raise LogbookError("finding edit requires a change")
        return
    if state.accepted is not None:
        raise LogbookError(f"{entry.finding_id} already accepted")
    if isinstance(entry, FindingDisposition) and entry.type == EntryType.finding_discard_undone:
        if state.discard is None:
            raise LogbookError("undo requires a discarded proposal")
    elif state.discard is not None:
        raise LogbookError(f"{entry.finding_id} is discarded")
    if isinstance(entry, Finding):
        if not _same_scope(state, entry):
            raise LogbookError("acceptance scope does not match proposed finding")
        if (
            state.revalidation is not None
            and entry.origin == "agent_proposed"
            and entry.basis == "evidence"
            and entry.citations != state.citation_entry.citations
        ):
            raise LogbookError("acceptance requires the revalidated citations")


@dataclass(frozen=True)
class ClaimStatus:
    valid: bool
    needs_correction: bool
    reasons: tuple[str, ...] = ()
    reevaluate: bool = False


def dependents(view: LogbookView, entry_id: str) -> tuple[str, ...]:
    """Return transitive current judgement dependents in log order."""
    found: set[str] = set()
    frontier = {entry_id}
    while frontier:
        next_frontier = {
            item.entry.id
            for item in view.current
            if item.entry.id not in found and set(getattr(item.entry, "depends_on", ())) & frontier
        }
        found.update(next_frontier)
        frontier = next_frontier
    order = {entry.id: entry.seq for entry in view.entries}
    return tuple(sorted(found, key=order.__getitem__))


def claim_status(view: LogbookView, entry_id: str) -> ClaimStatus:
    """Compute validity and correction reasons without mutating the append-only log."""
    current = view.by_id(entry_id)
    if current is None:
        return ClaimStatus(False, False, ("entry does not exist",))
    entry = current.entry
    invalid = (
        current.retracted
        or (isinstance(entry, Hypothesis) and entry.status == "refuted")
        or (isinstance(entry, Finding) and entry.verification == "withdrawn")
    )
    if invalid:
        reason = (
            "entry retracted"
            if current.retracted
            else (
                "hypothesis refuted"
                if isinstance(entry, Hypothesis)
                else "finding verification withdrawn"
            )
        )
        return ClaimStatus(False, False, (reason,))
    by_id = {item.entry.id: item for item in view.current}
    reasons: list[str] = []
    seen: set[str] = set()

    def inspect_dependencies(candidate_id: str, chain: tuple[str, ...]) -> None:
        candidate = by_id.get(candidate_id)
        if candidate is None:
            return
        for dependency_id in getattr(candidate.entry, "depends_on", ()):
            if dependency_id in seen:
                continue
            seen.add(dependency_id)
            dependency = by_id.get(dependency_id)
            if dependency is None:
                continue
            dependency_entry = dependency.entry
            dependency_invalid = (
                dependency.retracted
                or (
                    isinstance(dependency_entry, Hypothesis)
                    and dependency_entry.status == "refuted"
                )
                or (
                    isinstance(dependency_entry, Finding)
                    and dependency_entry.verification == "withdrawn"
                )
            )
            if dependency_invalid:
                reasons.append(" -> ".join((*chain, dependency_id, "invalid")))
            else:
                inspect_dependencies(dependency_id, (*chain, dependency_id))

    inspect_dependencies(entry_id, (entry_id,))
    return ClaimStatus(True, bool(reasons), tuple(reasons), current.reevaluate)


def has_collected_evidence(checks: tuple[tuple[Citation, CitationCheck], ...]) -> bool:
    """Whether any citation backs a claim with account evidence, not external material."""
    return any(
        result.exists
        and (
            result.status == CollectionStatus.collected
            if isinstance(citation, SnapshotCitation)
            else not citation.path.startswith("references/")
        )
        for citation, result in checks
    )


def has_item_evidence(
    phase_id: str, item_id: str, checks: tuple[tuple[Citation, CitationCheck], ...]
) -> bool:
    """Collection failures are evidence for the snapshot coverage item only."""
    if (phase_id, item_id) == ("phase-1", "1.7") and any(
        isinstance(citation, SnapshotCitation)
        and result.exists
        and result.status
        in {
            CollectionStatus.access_denied,
            CollectionStatus.service_disabled,
            CollectionStatus.error,
        }
        for citation, result in checks
    ):
        return True
    return has_collected_evidence(checks)


def _normalize_manual_path(directory: Path, entry: AttackPath) -> AttackPath:
    """Only saved, computed link provenance can attest a manual assertion."""
    if not entry.manual_links:
        return entry
    import re

    from drystone.facts.attack_paths import manual_path_id, opaque_node
    from drystone.mcp.reading import _attack_candidates
    from drystone.phases.loader import get_phase
    from drystone.project.store import load_project

    project = load_project(directory.name, base=directory.parent)
    supported = set()
    nodes = set()
    for item in get_phase("phase-8").items:
        if item.id not in ("8.3", "8.4", "8.5", "8.6", "8.7"):
            continue
        _, origins = _attack_candidates(directory, item, project)
        for generated, citations in origins.items():
            aliased = generated.model_copy(
                update={
                    "source": opaque_node(project.account_id, generated.source),
                    "target": opaque_node(project.account_id, generated.target),
                }
            )
            nodes.update((aliased.source, aliased.target))
            if generated.status == "verified" and all(
                any(origin.key == key and origin.region == generated.region for origin in citations)
                for key in generated.evidence
            ):
                supported.add(aliased)
    normalized = []
    for link in entry.manual_links:
        for node in (link.source, link.target):
            if not (
                re.fullmatch(r"inv:[0-9a-f]{20}", node)
                or node in ("internet",)
                or (re.fullmatch(r"ext-account:[0-9]{12}", node) and node in nodes)
            ):
                raise LogbookError("manual nodes require opaque inventory identifiers")
            if node not in nodes:
                raise LogbookError("manual node is absent from the current inventory")
        if link.status == "verified" and link not in supported:
            if entry.state == "confirmed":
                raise LogbookError("manual confirmation requires a supported verified link")
            link = link.model_copy(update={"status": type(link.status).deduced})
        normalized.append(link)
    links = tuple(normalized)
    identifier = manual_path_id(links[0].source, links[-1].target, links)
    return entry.model_copy(update={"manual_links": links, "path_id": identifier})


def _check_payload(
    project_dir: Path,
    entry: LogEntry,
    check: Callable[[Path, Citation], CitationCheck] | None = None,
) -> None:
    check = check or check_citation
    citations = getattr(entry, "citations", ())
    if isinstance(entry, Hypothesis):
        citations = tuple(c for indication in entry.indications for c in indication.citations)
    checks = []
    for citation in citations:
        if not isinstance(citation, (SnapshotCitation, ArtefactCitation)):
            raise LogbookError("malformed citation")
        result = check(project_dir, citation)
        if not result.exists:
            raise LogbookError("citation does not exist or is invalid")
        checks.append((citation, result))
    if isinstance(entry, AttackPath) and entry.state == "confirmed" and not entry.manual_links:
        from drystone.mcp.reading import _attack_candidates
        from drystone.phases.loader import get_phase
        from drystone.project.store import load_project

        project = load_project(project_dir.name, base=project_dir.parent)
        from hashlib import sha256

        matched = False
        for item in get_phase("phase-8").items:
            if item.id not in ("8.3", "8.4", "8.5", "8.6", "8.7"):
                continue
            search, origins = _attack_candidates(project_dir, item, project)
            for path in search.paths:
                if path.path_id != entry.path_id or not path.confirmable:
                    continue
                cited = (origin for link in path.links for origin in origins[link])
                fingerprint = sha256(
                    "|".join(
                        sorted(
                            f"{origin.snapshot}/{origin.key}@{origin.region}" for origin in cited
                        )
                    ).encode()
                ).hexdigest()
                matched |= fingerprint == entry.evidence_fingerprint
        if not matched:
            raise LogbookError("confirmation requires a current all-verified saved candidate")
    if isinstance(entry, AttackPath) and entry.manual_links:
        import re

        from drystone.project.snapshots import current_snapshot
        from drystone.project.store import load_project

        view = current_snapshot(project_dir)
        account = load_project(project_dir.name, base=project_dir.parent).account_id
        fingerprints = []
        for link in entry.manual_links:
            for node in (link.source, link.target):
                if node.startswith("ext-account:"):
                    continue
                if any(value != account for value in re.findall(r"(?<!\d)\d{12}(?!\d)", node)):
                    raise LogbookError("manual path contains a foreign account identifier")
            for key in link.evidence:
                current = view.get((key, link.region)) if view is not None else None
                if current is None:
                    raise LogbookError("manual path evidence must exist in the current snapshot")
                citation = SnapshotCitation(snapshot=current[1], key=key, region=link.region)
                if not check(project_dir, citation).exists:
                    raise LogbookError("manual path evidence is invalid")
                fingerprints.append(f"{current[1]}/{key}@{link.region}")
        if entry.state == "confirmed":
            from hashlib import sha256

            fingerprint = sha256("|".join(sorted(fingerprints)).encode()).hexdigest()
            if fingerprint != entry.evidence_fingerprint:
                raise LogbookError("manual confirmation needs current evidence fingerprint")
    if isinstance(entry, ProposedFinding) and entry.origin == "engine_proposed":
        if not any(
            isinstance(citation, SnapshotCitation) and result.status is CollectionStatus.collected
            for citation, result in checks
        ):
            raise LogbookError("predefined proposal requires collected snapshot evidence")
    if (
        isinstance(entry, Finding)
        and entry.basis == "evidence"
        and not has_collected_evidence(tuple(checks))
    ):
        raise LogbookError("finding requires collected evidence")
    if isinstance(entry, Discrepancy) and not has_collected_evidence(tuple(checks)):
        raise LogbookError("discrepancy requires collected evidence")
    if isinstance(entry, FindingRevalidated) and entry.basis == "evidence":
        if not has_collected_evidence(tuple(checks)):
            raise LogbookError("revalidation requires collected evidence")
        snapshots = [citation for citation in citations if isinstance(citation, SnapshotCitation)]
        if snapshots:
            from drystone.project.snapshots import current_snapshot

            view = current_snapshot(project_dir)
            for citation in snapshots:
                current = view.get((citation.key, citation.region)) if view is not None else None
                if current is None or current[1] != citation.snapshot:
                    raise LogbookError("revalidation requires a current snapshot citation")
    if isinstance(entry, ItemReviewed):
        if entry.basis == "evidence" and (
            not (entry.conclusion or "").strip()
            or not has_item_evidence(entry.phase_id, entry.item_id, tuple(checks))
        ):
            raise LogbookError("reviewed item requires conclusion and collected evidence")
        if entry.basis == "auditor_declaration" and not (entry.conclusion or "").strip():
            raise LogbookError("auditor declaration requires a statement")
        if entry.basis in {"not_applicable", "limitation"} and not (entry.reason or "").strip():
            raise LogbookError("not applicable or blocked item requires a reason")


IMMUTABLE_AMENDMENT_FIELDS = frozenset(
    {
        "type",
        "id",
        "seq",
        "ts",
        "schema_version",
        "origin",
        "confirmed_by_auditor",
        "depends_on",
        "phase_id",
        "item_id",
    }
)


def _amendment_problem(target: LogEntry, amendment: Amendment) -> str | None:
    if not isinstance(target, Judgement) or isinstance(target, Amendment):
        return "amendment cannot target a system entry"
    if isinstance(target, Finding) and target.finding_id is not None:
        return "amendment cannot change a tracked finding"
    if amendment.changes is not None:
        forbidden = IMMUTABLE_AMENDMENT_FIELDS.intersection(amendment.changes)
        # Typed answers are assertions in their own right; retract and record a new answer.
        if isinstance(target, Note) and "sensitivity" in amendment.changes:
            forbidden |= {"sensitivity"}
        if isinstance(target, Finding) and "finding_id" in amendment.changes:
            forbidden |= {"finding_id"}
        if isinstance(target, Note):
            forbidden |= {"client_request_id", "client_answer_source"}.intersection(
                amendment.changes
            )
        if forbidden:
            return "amendment cannot change " + ", ".join(sorted(forbidden))
    return None


def _amended_entry(target: LogEntry, changes: Mapping[str, object]) -> LogEntry:
    payload = {**target.model_dump(mode="json"), **changes}
    if isinstance(target, ItemReviewed):
        # A legacy resolution-only amendment continues to imply its matching basis.
        if "resolution" in changes and "basis" not in changes:
            if changes["resolution"] != target.resolution:
                payload.pop("basis")
        elif "basis" in changes and "resolution" not in changes:
            payload.pop("resolution")
    return ENTRY_ADAPTER.validate_python(payload)


def _apply(
    entries: list[LogEntry], line_numbers: list[int]
) -> tuple[tuple[CurrentEntry, ...], list[LineProblem]]:
    current: dict[str, CurrentEntry] = {}
    accepted_ids: dict[str, str] = {}
    problems: list[LineProblem] = []
    for entry, line in zip(entries, line_numbers, strict=True):
        if isinstance(entry, Amendment):
            target = current.get(entry.target_id)
            if target is None:
                problems.append(LineProblem(line, "amendment target missing"))
                continue
            problem = _amendment_problem(target.entry, entry)
            if problem is not None:
                problems.append(LineProblem(line, problem))
                continue
            changed = target.entry
            if entry.changes is not None:
                try:
                    changed = _amended_entry(changed, entry.changes)
                    if (
                        type(changed) is not type(target.entry)
                        or changed.id != target.entry.id
                        or changed.seq != target.entry.seq
                    ):
                        raise ValueError("amendment cannot change entry identity")
                except (ValueError, ValidationError) as exc:
                    problems.append(LineProblem(line, f"invalid amendment: {exc}"))
                    continue
            current[entry.target_id] = CurrentEntry(
                changed, target.retracted or entry.retracted, target.amendment_ids + (entry.id,)
            )
        else:
            if entry.id in current:
                problems.append(LineProblem(line, "duplicate entry id"))
            else:
                current[entry.id] = CurrentEntry(entry)
                if isinstance(entry, Finding) and entry.finding_id is not None:
                    accepted_ids.setdefault(entry.finding_id, entry.id)
                elif isinstance(entry, FindingEdit):
                    accepted_id = accepted_ids.get(entry.finding_id)
                    if accepted_id is not None:
                        row = current[accepted_id]
                        edited = row.entry.model_copy(update=entry.changes())
                        current[accepted_id] = replace(row, entry=edited)
    invalid_ids = {
        entry_id
        for entry_id, item in current.items()
        if item.retracted
        or (isinstance(item.entry, Hypothesis) and item.entry.status == "refuted")
        or (isinstance(item.entry, Finding) and item.entry.verification == "withdrawn")
    }
    for entry_id, item in tuple(current.items()):
        if not isinstance(item.entry, Hypothesis):
            continue
        indications = tuple(
            indication
            for indication in item.entry.indications
            if not (set(indication.depends_on) & invalid_ids)
        )
        removed = len(indications) != len(item.entry.indications)
        if removed:
            current[entry_id] = CurrentEntry(
                item.entry.model_copy(update={"indications": indications}),
                item.retracted,
                item.amendment_ids,
                True,
            )
    return tuple(current.values()), problems


def _dependency_problem(current: Mapping[str, CurrentEntry], entry: LogEntry) -> str | None:
    if not isinstance(entry, (Judgement, ProposedFinding)):
        return None
    dependencies = entry.depends_on
    if entry.id in dependencies:
        return "dependency cannot reference itself"
    if len(set(dependencies)) != len(dependencies):
        return "duplicate dependency"
    if any(dependency not in current for dependency in dependencies):
        return "dependency must reference an existing entry"
    if isinstance(entry, Hypothesis) and any(
        finding_id not in current or not isinstance(current[finding_id].entry, Finding)
        for finding_id in entry.finding_ids
    ):
        return "hypothesis finding_ids must reference existing findings"
    if isinstance(entry, Hypothesis) and any(
        dependency not in current
        for indication in entry.indications
        for dependency in indication.depends_on
    ):
        return "hypothesis indication dependency must reference an existing entry"
    # A fresh entry cannot close a cycle when it only points to existing entries.
    return None


def _parse(data: bytes) -> LogbookView:
    entries: list[LogEntry] = []
    entry_lines: list[int] = []
    problems: list[LineProblem] = []
    for line, raw in enumerate(data.splitlines(), 1):
        try:
            payload = json.loads(raw)
            if (
                isinstance(payload, dict)
                and payload.get("type") == "attack_path"
                and (payload.get("validation_version") is None)
            ):
                entry = LegacyAttackPath.model_validate(payload)
            else:
                entry = ENTRY_ADAPTER.validate_python(payload)
            if entries and entry.seq <= entries[-1].seq:
                raise ValueError("sequence must increase")
            entries.append(entry)
            entry_lines.append(line)
        except (ValueError, ValidationError) as exc:
            problems.append(LineProblem(line, f"invalid entry: {exc}"))
    current, amendment_problems = _apply(entries, entry_lines)
    return LogbookView(tuple(entries), tuple(problems + amendment_problems), current)


def _directory(project_dir: Path) -> Path:
    path = Path(project_dir)
    if path.is_symlink() or not path.is_dir():
        raise LogbookError("project must be an existing real directory")
    return path


def read_logbook(project_dir: Path) -> LogbookView:
    """Read valid lines in order; report corrupt lines without losing the trail."""
    path = _directory(project_dir) / "logbook.jsonl"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return LogbookView((), (), ())
    except OSError as exc:
        raise LogbookError(f"cannot open logbook: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise LogbookError("logbook must be a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            return _parse(stream.read())
    except OSError as exc:
        raise LogbookError(f"cannot read logbook: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _acquire_lock(fd: int, operation: int) -> None:
    acquire_file_lock(
        fd,
        operation,
        timeout_seconds=LOCK_TIMEOUT_SECONDS,
        retry_seconds=LOCK_RETRY_SECONDS,
        timeout_message="timed out waiting for logbook lock",
        timeout_error=LogbookError,
    )


def _append_records(
    project_dir: Path,
    build: Callable[[Path, LogbookView], tuple[LogEntry, ...]],
) -> tuple[LogEntry, ...]:
    directory = _directory(project_dir)
    path = directory / "logbook.jsonl"
    if path.is_symlink():
        raise LogbookError("refusing symlink logbook")
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise LogbookError("logbook must be a regular file")
        _acquire_lock(fd, fcntl.LOCK_EX)
        os.fchmod(fd, 0o600)
        os.chmod(directory, 0o700)
        with os.fdopen(fd, "r+b") as stream:
            fd = -1
            stream.seek(0)
            data = stream.read()
            entries = build(directory, _parse(data))
            if not entries:
                return entries
            rows = b"".join(
                json.dumps(
                    entry.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":")
                ).encode()
                + b"\n"
                for entry in entries
            )
            try:
                stream.write((b"\n" if data and not data.endswith(b"\n") else b"") + rows)
                stream.flush()
                os.fsync(stream.fileno())
            except OSError:
                # Preserve pre-existing bytes on a failed append.
                stream.seek(0)
                stream.truncate(len(data))
                stream.flush()
                raise
        if not data:
            parent_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        return entries
    finally:
        if fd >= 0:
            os.close(fd)


def append(
    project_dir: Path,
    entry_without_seq_id_ts: Mapping[str, object] | Callable[[LogbookView], Mapping[str, object]],
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    id_generator: Callable[[], str] = lambda: uuid.uuid4().hex,
    guard: Callable[[LogbookView], None] | None = None,
) -> LogEntry:
    """Lock, validate and durably append one record, assigning its identity.

    A callable builds the payload from the locked view when its contents depend on history.
    """
    guard_error: ValueError | None = None

    def build(directory, view):
        nonlocal guard_error
        try:
            if guard is not None:
                guard(view)
            payload = (
                entry_without_seq_id_ts(view)
                if callable(entry_without_seq_id_ts)
                else entry_without_seq_id_ts
            )
        except ValueError as exc:
            guard_error = exc
            raise
        if {"seq", "id", "ts"} & payload.keys():
            raise LogbookError("sequence, id and timestamp are writer-owned")
        seq = view.entries[-1].seq + 1 if view.entries else 1
        entry = ENTRY_ADAPTER.validate_python(
            {**payload, **metadata, **_finding_metadata(view, payload), "seq": seq}
        )
        if isinstance(entry, AttackPath) and entry.manual_links:
            entry = _normalize_manual_path(directory, entry)
        _check_finding_link(view, entry)
        if isinstance(entry, Note) and entry.client_request_id is not None:
            question = view.client_questions().get(entry.client_request_id)
            if question is None or not question.is_open:
                raise LogbookError("client answer must link to an open question")
        if isinstance(entry, Discrepancy) and entry.target_id is not None:
            disputed = view.by_id(entry.target_id)
            if disputed is None or disputed.retracted:
                raise LogbookError("discrepancy target must exist and be active")
        _check_payload(directory, entry)
        if isinstance(entry, (Judgement, ProposedFinding)):
            problem = _dependency_problem({item.entry.id: item for item in view.current}, entry)
            if problem is not None:
                raise LogbookError(problem)
        if isinstance(entry, Amendment):
            target = view.by_id(entry.target_id)
            if target is None:
                raise LogbookError("amendment target must exist and not be an amendment")
            problem = _amendment_problem(target.entry, entry)
            if problem is not None:
                raise LogbookError(problem)
            if entry.changes is not None:
                changed = _amended_entry(target.entry, entry.changes)
                if isinstance(changed, AttackPath) and changed.manual_links:
                    verified = _normalize_manual_path(directory, changed)
                    if verified != changed:
                        raise LogbookError(
                            "amended manual path must use supported links and full id"
                        )
                _check_payload(directory, changed)
        if any(old.id == entry.id for old in view.entries):
            raise LogbookError("duplicate entry id")
        return (entry,)

    try:
        if (
            not callable(entry_without_seq_id_ts)
            and {"seq", "id", "ts"} & entry_without_seq_id_ts.keys()
        ):
            raise LogbookError("sequence, id and timestamp are writer-owned")
        metadata = {"id": id_generator(), "ts": clock()}
        return _append_records(project_dir, build)[0]
    except (OSError, ValidationError, ValueError) as exc:
        if isinstance(exc, LogbookError) or exc is guard_error:
            raise
        raise LogbookError(f"cannot append logbook entry: {exc}") from exc


def append_proposals(
    project_dir: Path,
    proposals: Callable[[LogbookView], Iterable[Mapping[str, object]]],
) -> None:
    """Build and validate a proposal batch under one lock before appending any rows."""

    def build(directory, view):
        seq = view.entries[-1].seq if view.entries else 0
        last = _last_finding_number(view)
        current = {item.entry.id: item for item in view.current}
        ids = {entry.id for entry in view.entries}
        check = cache(check_citation)  # Share citation checks only within this batch.
        entries = []
        for offset, payload in enumerate(proposals(view), 1):
            if payload.get("type") != "proposed_finding":
                raise LogbookError("proposal batch requires proposed findings")
            if {"seq", "id", "ts", "finding_id"} & payload.keys():
                raise LogbookError("sequence, id, timestamp and finding id are writer-owned")
            entry = ProposedFinding.model_validate(
                {
                    **payload,
                    "seq": seq + offset,
                    "id": uuid.uuid4().hex,
                    "ts": datetime.now(UTC),
                    "finding_id": f"H-{last + offset}",
                }
            )
            _check_payload(directory, entry, check)
            if (problem := _dependency_problem(current, entry)) is not None:
                raise LogbookError(problem)
            if entry.id in ids:
                raise LogbookError("duplicate entry id")
            current[entry.id] = CurrentEntry(entry)
            ids.add(entry.id)
            entries.append(entry)
        return tuple(entries)

    try:
        _append_records(project_dir, build)
    except (OSError, ValueError) as exc:
        if isinstance(exc, LogbookError):
            raise
        raise LogbookError(f"cannot append logbook proposals: {exc}") from exc
