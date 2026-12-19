"""Read bounded audit logbook pages from the bound project."""

import re
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import NamedTuple, TypeVar

from mcp.server.mcpserver import MCPServer
from pydantic import TypeAdapter

from drystone.ai.safety import CredentialLeakError
from drystone.logbook.citations import ArtefactCitation, Citation, SnapshotCitation
from drystone.logbook.models import (
    Amendment,
    AuditRestarted,
    ClientRequest,
    DiagramCreated,
    Discrepancy,
    EntryType,
    Finding,
    FindingDisposition,
    FindingEdit,
    FindingRevalidated,
    FindingToRevalidate,
    Hypothesis,
    ItemReviewed,
    LegacyAttackPath,
    LiveRead,
    LogEntry,
    Note,
    PhaseClosed,
    PhaseReopened,
    PhaseStarted,
    ProposedFinding,
    ScopeDecision,
    TurnAttributable,
)
from drystone.logbook.store import CurrentEntry, FindingState, LogbookView, read_logbook
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import (
    ITEM_BASIS_LABEL,
    _bounded,
    _defuse_citations,
    _evidence_page,
    _live_citation_tokens,
    _phase_output,
    _safe_text,
)
from drystone.mcp.scribe.extract import annotation_scopes
from drystone.mcp.scribe.privacy import live_citation_token
from drystone.privacy.gate import PrivacyLeakError, model_gate
from drystone.privacy.redact import Redactor
from drystone.project.models import resolve_project_language
from drystone.project.store import load_project, project_dir

_SOURCE = "logbook"
# Leave room in the phase output budget for both sections and escaped delimiters.
_MAX_LIMIT = 25
_ENTRY_CHARS = 300
# Up to five lines per history row, within the shared phase output budget.
_HISTORY_PART_CHARS = 96
_CITATIONS = TypeAdapter(tuple[Citation, ...])
_TITLE_CHARS = 100
_AWAITING_REVALIDATION = "awaiting revalidation"
_T = TypeVar("_T")
_FINDING_EVENTS = (FindingDisposition, FindingEdit, FindingToRevalidate, FindingRevalidated)


def _history(
    view: LogbookView,
    active_phase: str | None,
    indexed: dict[str, tuple[str, str | None]],
    findings: dict[str, FindingState],
) -> Iterator[tuple[LogEntry, CurrentEntry, str | None, str | None]]:
    current = {row.entry.id: row for row in view.current}
    # Legacy notes have no scope index. Fall back to the phase lifecycle at their
    # sequence position, or to the saved selection when there is no lifecycle.
    has_lifecycle = any(isinstance(entry, (PhaseStarted, PhaseReopened)) for entry in view.entries)
    note_phase = None if has_lifecycle else active_phase
    scopes: dict[str, tuple[str | None, str | None]] = {}
    for record in view.entries:
        if isinstance(record, ProposedFinding):
            # Proposals are addressable by number but have a separate listing section.
            row = current[record.id]
            if row.entry.seq == record.seq:
                yield record, row, record.phase_id, record.item_id
            continue
        if isinstance(record, (PhaseStarted, PhaseReopened)):
            note_phase = record.phase_id
        if isinstance(record, Amendment):
            row = current.get(record.target_id)
            if row is None or record.id not in row.amendment_ids:
                continue
            entry = record
            phase, item = indexed.get(record.id, scopes[record.target_id])
        else:
            row = current[record.id]
            if row.entry.seq != record.seq:
                continue  # The reader kept the first occurrence of a duplicate id.
            entry = row.entry
            default_phase = getattr(entry, "phase_id", None)
            default_item = getattr(entry, "item_id", None)
            if isinstance(entry, _FINDING_EVENTS):
                finding = findings.get(entry.finding_id)
                if finding is not None:
                    default_phase = finding.proposal.phase_id
                    default_item = finding.proposal.item_id
            if isinstance(record, Finding) and record.finding_id is not None:
                entry = record  # Show the original acceptance and the edit events separately.
            if isinstance(entry, (Note, ScopeDecision, Discrepancy, LiveRead)):
                default_phase = note_phase
            if isinstance(entry, Discrepancy) and entry.target_id in scopes:
                default_phase, default_item = scopes[entry.target_id]
            if isinstance(entry, ClientRequest):
                # Coverage-generated requests store a service key in topic_block, not a phase.
                default_item = entry.unblocks
                point = re.fullmatch(r"([1-9])\.[1-9][0-9]*", default_item)
                default_phase = f"phase-{point[1]}" if point else note_phase
            if isinstance(entry, Note) and entry.client_request_id in scopes:
                phase, item = scopes[entry.client_request_id]
            else:
                phase, item = indexed.get(entry.id, (default_phase, default_item))
            scopes[entry.id] = (phase, item)
        yield entry, row, phase, item


class _HistoryLine(NamedTuple):
    text: str
    emitted: frozenset[str] = frozenset()


def _collapse(text: str, emitted: frozenset[str] = frozenset()) -> str:
    # Mask whole fields first (e.g. PEM keys). Recheck plain prose after collapsing
    # whitespace, which can create a Sources-list separator that wasn't there before.
    line = " ".join(_safe_text(text, emitted=emitted).split())
    return line if emitted else _defuse_citations(line)


def _full_text(text: str, emitted: frozenset[str]) -> str:
    safe = _safe_text(text, emitted=emitted).strip()
    # Keep paragraph breaks and indentation unless collapsing would reveal a pattern that
    # the listing's final safety pass would mask (e.g. "SecretAccessKey:\n value").
    collapsed = " ".join(safe.split())
    checked = _safe_text(collapsed, emitted=emitted)
    return safe if checked == collapsed else checked


def _one_line(text: str, limit: int, hint: str, emitted: frozenset[str] = frozenset()) -> str:
    line = _collapse(text, emitted)
    if len(line) <= limit:
        return line
    return _bounded(line, limit, emitted=emitted, suffix="…") + hint


def _sources(
    label: str, citations: tuple[Citation, ...], *, bracketed: bool = True
) -> _HistoryLine:
    parts = []
    emitted = set()
    for citation in citations:
        if isinstance(citation, SnapshotCitation):
            value = f"{citation.snapshot}/{citation.key}@{citation.region}"
            token = f"[[evidence:{value}]]" if bracketed else value
            parts.append(token)
            emitted.add(token)
        else:
            # Artefact paths are display text here, not inline snapshot references.
            parts.append(_collapse(f"; {citation.path}").removeprefix("; "))
    return _HistoryLine(label + "; ".join(parts), frozenset(emitted))


def _amendment_details(entry: Amendment, original: LogEntry) -> list[_HistoryLine]:
    claim = (
        getattr(original, "text", None)
        or getattr(original, "conclusion", None)
        or getattr(original, "reason", None)
        or getattr(original, "statement", "")
    )
    if isinstance(original, LegacyAttackPath):
        claim = Redactor().redact(claim)
    original_turn = getattr(original, "turn_id", None) or "-"
    details = [_HistoryLine(f"Original (turn {original_turn}): {claim}")]
    if citations := getattr(original, "citations", ()):
        details.append(_sources("Original sources: ", citations))
    correction_citations = entry.citations
    if entry.changes is not None:
        changes = []
        for field, value in entry.changes.items():
            if field == "citations":
                correction_citations += _CITATIONS.validate_python(value)
                changes.append("citations updated" if value else "citations removed")
            else:
                if isinstance(original, LegacyAttackPath) and field in {"text", "reason"}:
                    value = Redactor().redact(value) if isinstance(value, str) else value
                changes.append(f"{field}: {value}" if isinstance(value, str) else field)
        details.append(_HistoryLine(f"Change: {'; '.join(changes)}"))
    if correction_citations:
        details.append(_sources("Correction sources: ", correction_citations))
    return details


def _model_lines(entry: LogEntry, language: str, hint: str | None) -> list[str]:
    if not isinstance(entry, TurnAttributable) or not entry.answering_models:
        return []
    label = engine_text(
        "logbook.answering_models", language, models=", ".join(entry.answering_models)
    )
    text = _full_text(label, frozenset()) if hint is None else _one_line(label, _ENTRY_CHARS, hint)
    return [f"  {text}"]


def _entry_line(
    entry: LogEntry,
    target: CurrentEntry,
    item_id: str | None,
    *,
    original: LogEntry,
    question_answered: bool,
    needs_revalidation: bool,
    page_emitted: set[str],
    language: str,
    hint: str | None = None,
) -> str:
    full = hint is None
    basis = "-"
    kind = entry.type
    details: list[_HistoryLine] = []
    inline = frozenset()
    turn = getattr(target.entry, "turn_id", None) or "-"
    match entry:
        case ClientRequest():
            turn = entry.origin_id
            basis = "answered" if question_answered else "open"
            text = f"{entry.id} (priority: {entry.priority}): {entry.question}; reason: {entry.why}"
            if entry.answer.strip():
                text += f"; historical answer: {entry.answer}"
        case Note() if entry.client_request_id is not None:
            kind = "client_answer"
            basis = ITEM_BASIS_LABEL["auditor_declaration"]
            text = (
                f"question {entry.client_request_id}; source: {entry.client_answer_source}; "
                f"answer: {entry.text}"
            )
            if entry.sensitivity is not None:
                store = entry.sensitivity.store
                status = engine_text(f"data.sensitivity.{entry.sensitivity.sensitive}", language)
                label = engine_text("data.sensitivity.label", language, status=status)
                details.append(
                    _HistoryLine(f"{label} | {store.type} | {store.region} | {store.identifier}")
                )
        case Note():
            basis, text = entry.basis or "-", entry.text
            if entry.basis == "external_reference":
                basis = "external reference"
                text = f"{text}; {entry.url}"
        case ItemReviewed():
            basis = ITEM_BASIS_LABEL[entry.basis]
            text = "; ".join(filter(None, (entry.conclusion, entry.reason)))
        case LiveRead():
            basis, text = entry.outcome or "-", entry.text
        case Amendment():
            turn = entry.turn_id or "-"
            action = " (retracted)" if entry.retracted else ""
            text = f"target #{target.entry.seq}{action}: {entry.reason}"
            details = _amendment_details(entry, original)
        case DiagramCreated():
            text = f"{entry.subject} ({entry.diagram_type}): diagrams/{entry.file_name}"
            if full:
                details.append(_HistoryLine(f"Evidence fingerprint: {entry.evidence_fingerprint}"))
        case Discrepancy():
            text = f"target {entry.target_id}" if entry.target_id is not None else ""
            details = [
                _HistoryLine(f"Auditor: {entry.auditor_statement}"),
                _HistoryLine(f"Evidence: {entry.evidence_statement}"),
                _sources("Evidence sources: ", entry.citations),
            ]
        case ProposedFinding():
            turn = entry.source_turn_id or "-"
            label = f"; {_AWAITING_REVALIDATION}" if needs_revalidation else ""
            text = (
                f"{entry.finding_id} {entry.title} ({entry.severity}{label}): {entry.description}"
            )
        case Finding():
            if entry.finding_id is None:
                basis = entry.verification
                text = f"{entry.title} ({entry.severity}): {entry.description}"
            else:
                basis = ITEM_BASIS_LABEL[entry.basis]
                summary = f"accepted {entry.finding_id} {entry.title}"
                label = f"; {_AWAITING_REVALIDATION}" if needs_revalidation else ""
                detail = "; ".join(filter(None, (entry.statement, entry.description)))
                text = f"{summary} ({entry.severity}; {entry.verification}{label}): {detail}"
        case FindingDisposition():
            turn = entry.source_turn_id
            action = "discarded" if entry.type == EntryType.finding_discarded else "discard undone"
            text = f"{entry.finding_id} {action}: {entry.reason}"
        case FindingEdit():
            changes = "; ".join(f"{field}={value}" for field, value in entry.changes().items())
            text = f"{entry.finding_id} edited: {changes}"
        case FindingToRevalidate():
            changes = "; ".join(entry.changes)
            text = f"{entry.finding_id} {_AWAITING_REVALIDATION} ({entry.snapshot}): {changes}"
        case FindingRevalidated():
            turn = entry.source_turn_id
            basis = ITEM_BASIS_LABEL[entry.basis]
            detail = entry.statement
            if not detail and not full:
                detail, inline = _sources(
                    "",
                    tuple(
                        c
                        for c in entry.citations
                        if isinstance(c, SnapshotCitation) or not c.path.startswith("live/")
                    ),
                    bracketed=False,
                )
            text = f"{entry.finding_id} revalidated" + (f": {detail}" if detail else "")
        case Hypothesis():
            basis, text = entry.status, entry.statement
        case PhaseClosed():
            groups = (
                ("Declared limitations", entry.declared_limitations),
                ("Untreated optional items", entry.untreated_optional),
                ("Undecided proposals", entry.undecided_proposals),
            )
            parts = [f"{label}: {', '.join(ids)}" for label, ids in groups if ids]
            if entry.reason:
                parts.append(entry.reason)
            text = "; ".join(parts)
        case PhaseReopened():
            text = entry.reason
        case AuditRestarted():
            text = (
                f"trabajo anterior archivado en {entry.archive}"
                if language == "es"
                else f"previous work archived in {entry.archive}"
            )
        case LegacyAttackPath():
            text = Redactor().redact(entry.text)
        case _:
            text = getattr(entry, "text", "")
    item = item_id or "-"
    retracted = "[retracted] " if target.retracted and not isinstance(entry, Amendment) else ""
    prefix = f"#{entry.seq} {kind} {basis} {item} {turn} {retracted}"
    header = f"{_collapse(prefix)} {text}" if inline else prefix + text
    citations = getattr(entry, "citations", ())
    models = _model_lines(entry, language, hint)
    page_emitted.update(inline)
    if full:
        other_sources = []
        live_sources = []
        for citation in citations:
            if isinstance(citation, ArtefactCitation) and (
                token := live_citation_token(citation.path)
            ):
                live_sources.append(f"  Source: {token}")
            else:
                other_sources.append(citation)
        if other_sources and not isinstance(entry, Discrepancy):
            details.append(_sources("Sources: ", tuple(other_sources)))
        page_emitted.update(token for detail in details for token in detail.emitted)
        return "\n".join(
            [
                _full_text(header, inline),
                *models,
                *(f"  {_full_text(line.text, line.emitted)}" for line in details),
                *dict.fromkeys(live_sources),
            ]
        )

    page_emitted.update(token for detail in details for token in detail.emitted)
    return "\n".join(
        [
            _one_line(header, _HISTORY_PART_CHARS if details else _ENTRY_CHARS, hint, inline),
            *models,
            *(
                f"  {_one_line(line.text, _HISTORY_PART_CHARS, hint, line.emitted)}"
                for line in details
            ),
            *_live_source_lines(citations),
        ]
    )


def _live_source_lines(citations: Iterable[Citation]) -> list[str]:
    return [f"  Source: {token}" for token in _live_citation_tokens(citations)]


def _page(rows: Sequence[_T], limit: int, page: int) -> Sequence[_T]:
    end = max(0, len(rows) - (page - 1) * limit)
    return rows[max(0, end - limit) : end]


def register_logbook_tool(server: MCPServer, slug: str, root: Path) -> None:
    """Bind the logbook reader to a saved project."""

    @server.tool(structured_output=False)
    def logbook_read(
        phase_id: str | None = None,
        item_id: str | None = None,
        limit: int = 20,
        page: int = 1,
        seq: int | None = None,
    ) -> str:
        """Read annotations and finding states for a phase (default: active), optionally by item.

        Page 1 has the latest entries, oldest first within each page. Limit applies to each
        section (1–25). An item filter excludes notes with no recorded item.
        With seq, read one logbook entry by its #number across all phases, ignoring phase_id,
        item_id and limit. Use page to continue a long entry from start to finish.
        """
        try:
            project = load_project(slug, base=root)
            selected = project.active_phase if phase_id is None else phase_id
            if seq is None and selected is None:
                message = "No active phase."
                model_gate(message)
                return message
            if seq is None and not 1 <= limit <= _MAX_LIMIT:
                return _phase_output(
                    f"Limit out of range; choose 1 to {_MAX_LIMIT}.", source=_SOURCE
                )
            directory = project_dir(slug, base=root)
            view = read_logbook(directory)
            states = view.findings()
            marked = {
                finding_id for finding_id, state in states.items() if state.needs_revalidation
            }
            language = resolve_project_language(project.language)
            history = _history(view, project.active_phase, annotation_scopes(directory), states)
            originals = {entry.seq: entry for entry in view.entries}
            answered = {
                key for key, question in view.client_questions().items() if not question.is_open
            }
            emitted: set[str] = set()

            def render(entry: LogEntry, target: CurrentEntry, item: str | None) -> str:
                return _entry_line(
                    entry,
                    target,
                    item,
                    original=originals[target.entry.seq],
                    question_answered=entry.id in answered,
                    needs_revalidation=(
                        isinstance(entry, (Finding, ProposedFinding)) and entry.finding_id in marked
                    ),
                    page_emitted=emitted,
                    language=language,
                    hint=engine_text("logbook.full_hint", language, seq=entry.seq)
                    if seq is None
                    else None,
                )

            if seq is not None:
                for entry, target, _, item in history:
                    if entry.seq == seq:
                        text = render(entry, target, item)
                        return _evidence_page(
                            text,
                            page,
                            "",
                            uncapped=True,
                            emitted=frozenset(emitted),
                            source=_SOURCE,
                            lines=True,
                        )
                return _phase_output(engine_text("logbook.unknown_entry", language), source=_SOURCE)

            entries = [
                (entry, target, item)
                for entry, target, phase, item in history
                if not isinstance(entry, ProposedFinding)
                and (
                    phase == selected
                    or (phase is None and isinstance(entry, (ScopeDecision, DiagramCreated)))
                )
                and (item_id is None or item == item_id)
            ]
            proposals = [
                state.proposal
                for state in states.values()
                if state.undecided
                and state.proposal.phase_id == selected
                and (item_id is None or state.proposal.item_id == item_id)
            ]
            total = max(1, (max(len(entries), len(proposals)) + limit - 1) // limit)
            if not 1 <= page <= total:
                return _phase_output(f"Page out of range; choose 1 to {total}.", source=_SOURCE)
            annotations = [render(*row) for row in _page(entries, limit, page)]
            findings = []
            for proposal in _page(proposals, limit, page):
                hint = engine_text("logbook.full_hint", language, seq=proposal.seq)
                label = f"{proposal.finding_id} {_one_line(proposal.title, _TITLE_CHARS, hint)}"
                label += f" ({proposal.severity})"
                if proposal.finding_id in marked:
                    label += f" · {_AWAITING_REVALIDATION}"
                findings.extend(
                    (
                        label,
                        *_model_lines(proposal, language, hint),
                        *_live_source_lines(proposal.citations),
                    )
                )
            lines = [
                f"Page {page} of {total}",
                *(annotations or ["No entries on this page."]),
                "Proposed findings:",
                *(findings or ["None on this page."]),
            ]
            return _phase_output("\n".join(lines), source=_SOURCE, emitted=frozenset(emitted))
        except (CredentialLeakError, PrivacyLeakError):
            return _phase_output("Logbook data withheld by the privacy gate.", source=_SOURCE)
        except (OSError, ValueError):
            return _phase_output("Logbook unavailable.", source=_SOURCE)
