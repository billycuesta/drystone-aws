"""Logbook-derived point and phase progress, plus guarded phase operations."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Literal
from uuid import uuid4

from drystone.core.evidence import load_snapshot
from drystone.logbook.citations import SnapshotCitation, check_citation, read_snapshot_entry
from drystone.logbook.models import (
    Finding,
    ItemBasis,
    ItemProposed,
    ItemReviewed,
    PhaseClosed,
    ProposedFinding,
    SnapshotCollected,
)
from drystone.logbook.store import (
    CurrentEntry,
    LogbookView,
    _apply,
    append,
    claim_status,
    has_collected_evidence,
    has_item_evidence,
)
from drystone.phases.loader import get_phase as load_phase
from drystone.phases.loader import list_phases
from drystone.phases.models import CatalogError, Item, Phase


class PointState(StrEnum):
    pending = "pending"
    reviewed = "reviewed"
    finding = "finding"
    not_applicable = "not_applicable"
    blocked = "blocked"
    revalidate = "revalidate"


class PhaseStatus(StrEnum):
    not_started = "not_started"
    in_progress = "in_progress"
    closed = "closed"


class ProgressError(ValueError):
    """A phase operation is invalid under current catalog or logbook state."""

    def __init__(self, message: str, item_ids: Iterable[str] = ()) -> None:
        super().__init__(message)
        self.item_ids = tuple(item_ids)


@dataclass(frozen=True)
class ProgressProblem:
    entry_id: str
    reason: str


@dataclass(frozen=True)
class PointResult:
    item_id: str
    state: PointState
    entry_id: str | None
    problems: tuple[ProgressProblem, ...] = ()
    basis: ItemBasis | None = None


@dataclass(frozen=True)
class PhaseSummary:
    phase_id: str
    status: PhaseStatus
    items: tuple[PointResult, ...]
    required_open: tuple[str, ...]
    required_blocked: tuple[str, ...]
    optional_not_reviewed: tuple[str, ...]
    resolved_required: int
    total_required: int
    problems: tuple[ProgressProblem, ...] = ()
    last_closure: PhaseClosed | None = None
    later_evidence: bool = False


@dataclass(frozen=True)
class StartResult:
    entry: object
    earlier_required_open: tuple[tuple[str, str], ...]
    earlier_required_blocked: tuple[tuple[str, str], ...]


def _catalog(phases: Iterable[Phase] | None) -> tuple[Phase, ...]:
    if phases is not None:
        return tuple(phases)
    return tuple(load_phase(info.id) for info in list_phases() if info.available)


def _phase(phase_id: str, phases: Iterable[Phase] | None) -> Phase:
    for phase in _catalog(phases):
        if phase.id == phase_id:
            return phase
    if phases is None:
        return load_phase(phase_id)
    raise CatalogError(f"unknown or unavailable phase: {phase_id}")


def _current_entries(view: LogbookView) -> tuple[CurrentEntry, ...]:
    return tuple(current for current in view.current if not current.retracted)


def _entry_points(entry: object) -> tuple[str, str] | None:
    if isinstance(entry, (ItemReviewed, Finding)):
        return entry.phase_id, entry.item_id
    return None


def _unknown_problems(view: LogbookView, phases: tuple[Phase, ...]) -> tuple[ProgressProblem, ...]:
    known = {phase.id: {item.id for item in phase.items} for phase in phases}
    problems = []
    for current in _current_entries(view):
        pair = _entry_points(current.entry)
        if pair is None:
            continue
        phase_id, item_id = pair
        if phase_id not in known:
            problems.append(ProgressProblem(current.entry.id, f"unknown phase {phase_id}"))
        elif item_id not in known[phase_id]:
            problems.append(ProgressProblem(current.entry.id, f"unknown item {phase_id}/{item_id}"))
    return tuple(problems)


def _resolve_current_snapshot_view(project_dir: Path | None, precomputed: Mapping | None):
    if precomputed is not None or project_dir is None:
        return precomputed, None
    from drystone.project.snapshots import current_snapshot

    try:
        return current_snapshot(project_dir), None
    except (OSError, ValueError) as exc:
        return None, f"current snapshot could not be read: {exc}"


def _point_entries(
    entries: Iterable[CurrentEntry], phase_id: str, item_id: str
) -> list[CurrentEntry]:
    # An undone review stays in the logbook but no longer treats the item.
    return [
        current
        for current in entries
        if isinstance(current.entry, (ItemReviewed, Finding))
        and current.entry.phase_id == phase_id
        and current.entry.item_id == item_id
        and not (isinstance(current.entry, ItemReviewed) and current.retracted)
    ]


def _uses_snapshot(entries: Iterable[CurrentEntry], phase_id: str, item_ids: set[str]) -> bool:
    for item_id in item_ids:
        matches = [current.entry for current in _point_entries(entries, phase_id, item_id)]
        findings = [entry for entry in matches if isinstance(entry, Finding)]
        reviews = [entry for entry in matches if isinstance(entry, ItemReviewed)]
        deciding = max(findings or reviews, key=lambda entry: entry.seq, default=None)
        if deciding is not None and any(
            isinstance(citation, SnapshotCitation) for citation in deciding.citations
        ):
            return True
    return False


def _differs_from_current_snapshot(project_dir: Path, citations, current_view: Mapping) -> bool:
    active_names = getattr(
        current_view, "snapshot_names", frozenset(snapshot for _, snapshot in current_view.values())
    )
    from drystone.project.compare import snapshot_entries_equal

    for citation in citations:
        if not isinstance(citation, SnapshotCitation) or citation.snapshot in active_names:
            continue
        latest = current_view.get((citation.key, citation.region))
        if latest is None:
            return True
        cited = read_snapshot_entry(project_dir, citation)
        if cited is None or not snapshot_entries_equal(cited, latest[0]):
            return True
    return False


def _state_for_entries(
    item: Item,
    phase_id: str,
    entries: Iterable[CurrentEntry],
    project_dir: Path | None,
    current_snapshot_view: Mapping | None = None,
    snapshot_error: str | None = None,
    view: LogbookView | None = None,
) -> PointResult:
    matches = _point_entries(entries, phase_id, item.id)
    valid_matches = [
        current
        for current in matches
        if not current.retracted
        and not (isinstance(current.entry, Finding) and current.entry.verification == "withdrawn")
    ]
    deciding = max(valid_matches, key=lambda current: current.entry.seq) if valid_matches else None
    if deciding is None:
        if not matches:
            return PointResult(item.id, PointState.pending, None)
        deciding = max(matches, key=lambda current: current.entry.seq)
        entry = deciding.entry
        if deciding.retracted:
            reason = "deciding claim was retracted"
        elif isinstance(entry, Finding) and entry.verification == "withdrawn":
            reason = "finding verification withdrawn"
        else:
            reason = "deciding claim is invalid"
        return PointResult(
            item.id,
            PointState.revalidate,
            entry.id,
            (ProgressProblem(entry.id, reason),),
        )
    entry = deciding.entry
    if view is not None:
        status = claim_status(view, entry.id)
        if status.needs_correction or not status.valid:
            return PointResult(
                item.id,
                PointState.revalidate,
                entry.id,
                tuple(ProgressProblem(entry.id, reason) for reason in status.reasons),
            )
    if snapshot_error and any(
        isinstance(citation, SnapshotCitation) for citation in getattr(entry, "citations", ())
    ):
        return PointResult(
            item.id,
            PointState.revalidate,
            entry.id,
            (ProgressProblem(entry.id, snapshot_error),),
        )
    if project_dir is not None:
        checks = tuple(
            (citation, check_citation(project_dir, citation))
            for citation in getattr(entry, "citations", ())
        )
        needs_evidence = isinstance(entry, (Finding, ItemReviewed)) and entry.basis == "evidence"
        if any(not result.exists for _, result in checks) or (
            needs_evidence
            and not (
                has_item_evidence(entry.phase_id, entry.item_id, checks)
                if isinstance(entry, ItemReviewed)
                else has_collected_evidence(checks)
            )
        ):
            return PointResult(item.id, PointState.revalidate, entry.id)
        if current_snapshot_view is not None and _differs_from_current_snapshot(
            project_dir, getattr(entry, "citations", ()), current_snapshot_view
        ):
            return PointResult(item.id, PointState.revalidate, entry.id)
    if isinstance(entry, Finding):
        state = PointState.finding
    else:
        state = {
            "reviewed": PointState.reviewed,
            "not_applicable": PointState.not_applicable,
            "blocked": PointState.blocked,
        }[entry.resolution]
    return PointResult(
        item.id,
        state,
        entry.id,
        basis=entry.basis,
    )


def get_point_state(
    item: Item,
    view: LogbookView,
    project_dir: Path | None = None,
    *,
    phases: Iterable[Phase] | None = None,
    current_snapshot_view: Mapping | None = None,
) -> PointResult:
    catalog = _catalog(phases)
    known_phase = next(
        (phase for phase in catalog if any(candidate.id == item.id for candidate in phase.items)),
        None,
    )
    if known_phase is None:
        raise CatalogError(f"item is not in the phase catalog: {item.id}")
    actual_phase_id = known_phase.id
    problems = _unknown_problems(view, catalog)
    entries = view.current
    current_view, snapshot_error = (
        _resolve_current_snapshot_view(project_dir, current_snapshot_view)
        if project_dir is not None and _uses_snapshot(entries, actual_phase_id, {item.id})
        else (current_snapshot_view, None)
    )
    result = _state_for_entries(
        item, actual_phase_id, entries, project_dir, current_view, snapshot_error, view
    )
    return replace(result, problems=problems + result.problems)


def phase_status(
    phase_id: str, view: LogbookView, *, phases: Iterable[Phase] | None = None
) -> PhaseStatus:
    phase = _phase(phase_id, phases)
    lifecycle = [
        current.entry
        for current in _current_entries(view)
        if getattr(current.entry, "phase_id", None) == phase.id
        and current.entry.type in {"phase_started", "phase_closed", "phase_reopened"}
    ]
    starts = [entry for entry in lifecycle if entry.type == "phase_started"]
    if not starts:
        return PhaseStatus.not_started
    last_start = max(entry.seq for entry in starts)
    later = [entry for entry in lifecycle if entry.seq > last_start]
    last = max(later, key=lambda entry: entry.seq) if later else None
    return (
        PhaseStatus.closed
        if last is not None and last.type == "phase_closed"
        else PhaseStatus.in_progress
    )


def _historical_snapshot_view(
    project_dir: Path,
    full: SnapshotCollected,
    complements: tuple[str, ...] = (),
    precomputed: Mapping | None = None,
):
    from drystone.project.snapshots import combined_snapshot

    names = {full.snapshot, *complements}
    if full.inventory_snapshot:
        names.add(full.inventory_snapshot)
    if names == getattr(precomputed, "snapshot_names", None):
        return precomputed

    root = project_dir / "snapshots"
    if root.is_symlink() or any(
        not name or Path(name).name != name or name == ".." or (root / name).is_symlink()
        for name in names
    ):
        raise ValueError("invalid snapshot directory in the logbook")
    snapshot = load_snapshot(root / full.snapshot)
    supplemental = tuple((name, load_snapshot(root / name)) for name in complements)
    if full.inventory_snapshot:
        inventory = load_snapshot(root / full.inventory_snapshot)
        return combined_snapshot(inventory, ((full.snapshot, snapshot), *supplemental))
    return combined_snapshot(snapshot, supplemental)


def _phase_later_evidence(
    phase: Phase,
    closure: PhaseClosed | None,
    view: LogbookView,
    project_dir: Path | None,
    current_view: Mapping | None,
) -> bool:
    if closure is None or project_dir is None:
        return False
    snapshots = tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))
    fulls = tuple(entry for entry in snapshots if entry.kind == "full")
    later_fulls = tuple(entry for entry in fulls if entry.seq > closure.seq)
    if not later_fulls:
        return False

    # Freeze the deciding citations at the last closure, before later reviews or amendments.
    entries_at_close = [entry for entry in view.entries if entry.seq < closure.seq]
    decisions, _ = _apply(entries_at_close, [entry.seq for entry in entries_at_close])
    by_id = {current.entry.id: current.entry for current in decisions}
    citations = set()
    for item in phase.items:
        result = _state_for_entries(item, phase.id, decisions, None)
        if result.entry_id is not None and result.state is not PointState.revalidate:
            citations.update(
                citation
                for citation in getattr(by_id[result.entry_id], "citations", ())
                if isinstance(citation, SnapshotCitation)
            )
    if not citations:
        return False

    # Compare with the evidence already available when the auditor closed, even if a
    # citation was stale then. A fresh copy of that evidence is not a new change.
    baseline_full = next((entry for entry in reversed(fulls) if entry.seq < closure.seq), None)
    if baseline_full is None:
        baseline = {
            (citation.key, citation.region): read_snapshot_entry(project_dir, citation)
            for citation in sorted(citations, key=lambda citation: citation.snapshot)
        }
    else:
        complements = tuple(
            entry.snapshot
            for entry in snapshots
            if entry.kind == "complement"
            and entry.parent == baseline_full.snapshot
            and entry.seq < closure.seq
        )
        try:
            family = _historical_snapshot_view(project_dir, baseline_full, complements)
        except (OSError, ValueError):
            return False
        baseline = {
            (citation.key, citation.region): family.get((citation.key, citation.region), (None,))[0]
            for citation in citations
        }

    from drystone.project.compare import snapshot_entries_equal

    for full in later_fulls:
        try:
            newer = _historical_snapshot_view(project_dir, full, precomputed=current_view)
        except (OSError, ValueError):
            continue
        for pair, old in baseline.items():
            new = newer.get(pair, (None,))[0]
            if old is None or new is None:
                if old is not new:
                    return True
            elif not snapshot_entries_equal(old, new):
                return True
    return False


def _last_closure(view: LogbookView, phase_id: str) -> PhaseClosed | None:
    return max(
        (
            current.entry
            for current in view.by_type("phase_closed")
            if not current.retracted
            and isinstance(current.entry, PhaseClosed)
            and current.entry.phase_id == phase_id
        ),
        key=lambda entry: entry.seq,
        default=None,
    )


def phases_with_later_evidence(
    project_dir: Path,
    view: LogbookView,
    *,
    phases: Iterable[Phase] | None = None,
    current_snapshot_view: Mapping | None = None,
) -> tuple[str, ...]:
    """List marked phases, including those not currently selected or reopened."""
    return tuple(
        phase.id
        for phase in _catalog(phases)
        if _phase_later_evidence(
            phase, _last_closure(view, phase.id), view, project_dir, current_snapshot_view
        )
    )


def summarize_phase(
    phase_id: str,
    view: LogbookView,
    project_dir: Path | None = None,
    *,
    phases: Iterable[Phase] | None = None,
    current_snapshot_view: Mapping | None = None,
) -> PhaseSummary:
    catalog = _catalog(phases)
    phase = _phase(phase_id, catalog)
    entries = view.current
    unknown = _unknown_problems(view, catalog)
    current_view, snapshot_error = (
        _resolve_current_snapshot_view(project_dir, current_snapshot_view)
        if project_dir is not None
        and _uses_snapshot(entries, phase.id, {item.id for item in phase.items})
        else (current_snapshot_view, None)
    )
    results = tuple(
        _state_for_entries(item, phase.id, entries, project_dir, current_view, snapshot_error, view)
        for item in phase.items
    )

    def is_required(item: Item) -> bool:
        return item.required or (
            item.required_when_phase_closed is not None
            and phase_status(item.required_when_phase_closed, view, phases=catalog)
            is PhaseStatus.closed
        )

    required_open = tuple(
        result.item_id
        for item, result in zip(phase.items, results, strict=True)
        if is_required(item) and result.state in {PointState.pending, PointState.revalidate}
    )
    blocked = tuple(
        result.item_id
        for item, result in zip(phase.items, results, strict=True)
        if is_required(item) and result.state is PointState.blocked
    )
    optional = tuple(
        result.item_id
        for item, result in zip(phase.items, results, strict=True)
        if not is_required(item) and result.state in {PointState.pending, PointState.revalidate}
    )
    required = [
        result for item, result in zip(phase.items, results, strict=True) if is_required(item)
    ]
    resolved = sum(
        result.state not in {PointState.pending, PointState.revalidate} for result in required
    )
    last_closure = _last_closure(view, phase.id)
    return PhaseSummary(
        phase.id,
        phase_status(phase.id, view, phases=catalog),
        results,
        required_open,
        blocked,
        optional,
        resolved,
        len(required),
        unknown + tuple(problem for result in results for problem in result.problems),
        last_closure=last_closure,
        later_evidence=_phase_later_evidence(phase, last_closure, view, project_dir, current_view),
    )


def _ensure_open(view: LogbookView, phase_id: str, catalog: tuple[Phase, ...]) -> None:
    if phase_status(phase_id, view, phases=catalog) is not PhaseStatus.in_progress:
        raise ProgressError(f"phase {phase_id} is not in progress")


def phase_prerequisite_met(project_dir: Path, phase_id: str, view: LogbookView) -> bool:
    """Whether the evidence prerequisite for starting this phase is readable."""
    if phase_id == "phase-1":
        return True
    full = next(
        (
            entry
            for entry in reversed(view.entries)
            if isinstance(entry, SnapshotCollected) and entry.kind == "full"
        ),
        None,
    )
    if full is None:
        return False
    try:
        _historical_snapshot_view(project_dir, full)
    except (OSError, ValueError):
        return False
    return True


def require_phase_prerequisite(project_dir: Path, phase_id: str, view: LogbookView) -> None:
    """Reject phase transitions when their full snapshot is not readable."""
    if phase_prerequisite_met(project_dir, phase_id, view):
        return
    number = phase_id.removeprefix("phase-")
    raise ProgressError(
        f"phase {number} requires a readable full snapshot. "
        "Confirm regions and capture the full snapshot (item 1.3); "
        "I can help start the capture. / "
        f"La fase {number} requiere un snapshot completo legible. "
        "Confirme las regiones y capture el snapshot completo (punto 1.3); "
        "puedo ayudar a iniciar la captura."
    )


def start_phase(
    project_dir: Path, phase_id: str, *, phases: Iterable[Phase] | None = None
) -> StartResult:
    catalog = _catalog(phases)
    phase = _phase(phase_id, catalog)
    earlier_required_open: list[tuple[str, str]] = []
    earlier_required_blocked: list[tuple[str, str]] = []

    def guard(view: LogbookView) -> None:
        if phase_status(phase_id, view, phases=catalog) is not PhaseStatus.not_started:
            raise ProgressError(f"phase {phase_id} is already started or closed")
        require_phase_prerequisite(project_dir, phase.id, view)
        if phase.number > 1:
            for earlier in catalog:
                if earlier.number >= phase.number:
                    continue
                summary = summarize_phase(
                    earlier.id,
                    view,
                    project_dir,
                    phases=catalog,
                )
                earlier_required_open.extend(
                    (earlier.id, item_id) for item_id in summary.required_open
                )
                earlier_required_blocked.extend(
                    (earlier.id, item_id) for item_id in summary.required_blocked
                )

    entry = append(project_dir, {"type": "phase_started", "phase_id": phase.id}, guard=guard)
    return StartResult(entry, tuple(earlier_required_open), tuple(earlier_required_blocked))


def record_resolution(
    project_dir: Path,
    phase_id: str,
    item_id: str,
    resolution: str | None = None,
    *,
    basis: ItemBasis | None = None,
    review_id: str | None = None,
    expected_proposal: ItemProposed | None = None,
    conclusion: str | None = None,
    reason: str | None = None,
    citations: Iterable[Mapping[str, object]] = (),
    depends_on: Iterable[str] = (),
    origin: Literal["auditor", "agent_proposed"] = "auditor",
    phases: Iterable[Phase] | None = None,
):
    catalog = _catalog(phases)

    def guard(view: LogbookView) -> None:
        phase = _phase(phase_id, catalog)
        _ensure_open(view, phase_id, catalog)
        if item_id not in {item.id for item in phase.items}:
            raise ProgressError(f"unknown catalog item {phase_id}/{item_id}", (item_id,))
        if expected_proposal is not None:
            from drystone.phases.review import proposal_status

            live, _ = proposal_status(view, phase_id)
            if live.get(item_id) != expected_proposal:
                raise ProgressError("item proposal changed")
            point = next(
                row
                for row in summarize_phase(phase_id, view, project_dir).items
                if row.item_id == item_id
            )
            if point.state is not PointState.pending:
                raise ProgressError("item already addressed")

    return append(
        project_dir,
        {
            "type": "item_reviewed",
            "phase_id": phase_id,
            "item_id": item_id,
            **({"resolution": resolution} if resolution is not None else {}),
            **({"basis": basis} if basis is not None else {}),
            "conclusion": conclusion,
            "reason": reason,
            "citations": list(citations),
            "depends_on": list(depends_on),
            "origin": origin,
            "confirmed_by_auditor": True,
        },
        guard=guard,
        id_generator=lambda: review_id if review_id is not None else uuid4().hex,
    )


def record_finding(
    project_dir: Path,
    phase_id: str,
    item_id: str,
    finding: Mapping[str, object],
    *,
    depends_on: Iterable[str] | None = None,
    origin: Literal["auditor", "agent_proposed"] = "auditor",
    phases: Iterable[Phase] | None = None,
    expected_proposal: ProposedFinding | None = None,
):
    catalog = _catalog(phases)

    def guard(view: LogbookView) -> None:
        if expected_proposal is not None:
            state = view.findings().get(expected_proposal.finding_id)
            if state is None or state.proposal != expected_proposal:
                raise ProgressError("Proposed finding changed; request acceptance again")
            if state.accepted is not None:
                raise ProgressError(f"{expected_proposal.finding_id} already accepted")
        phase = _phase(phase_id, catalog)
        _ensure_open(view, phase_id, catalog)
        if item_id not in {item.id for item in phase.items}:
            raise ProgressError(f"unknown catalog item {phase_id}/{item_id}", (item_id,))

    payload = {
        **finding,
        "type": "finding",
        "phase_id": phase_id,
        "item_id": item_id,
        "origin": origin,
        "confirmed_by_auditor": True,
    }
    if depends_on is not None:
        payload["depends_on"] = list(depends_on)
    return append(project_dir, payload, guard=guard)


def close_phase(
    project_dir: Path,
    phase_id: str,
    *,
    undecided_proposals: tuple[str, ...] = (),
    guard: Callable[[LogbookView, PhaseSummary], None] | None = None,
    phases: Iterable[Phase] | None = None,
) -> PhaseClosed:
    catalog = _catalog(phases)

    def payload(view: LogbookView) -> Mapping[str, object]:
        summary = summarize_phase(phase_id, view, project_dir, phases=catalog)
        if guard is not None:
            guard(view, summary)
        if summary.status is not PhaseStatus.in_progress:
            raise ProgressError(f"phase {phase_id} is not in progress")
        return {
            "type": "phase_closed",
            "phase_id": phase_id,
            "declared_limitations": summary.required_open,
            "untreated_optional": summary.optional_not_reviewed,
            "undecided_proposals": undecided_proposals,
        }

    entry = append(project_dir, payload)
    assert isinstance(entry, PhaseClosed)
    return entry


def reopen_phase(
    project_dir: Path,
    phase_id: str,
    *,
    reason: str,
    phases: Iterable[Phase] | None = None,
):
    catalog = _catalog(phases)

    def guard(view: LogbookView) -> None:
        if phase_status(phase_id, view, phases=catalog) is not PhaseStatus.closed:
            raise ProgressError(f"phase {phase_id} is not closed")
        require_phase_prerequisite(project_dir, phase_id, view)
        if not reason.strip():
            raise ProgressError("a non-empty reopen reason is required")

    return append(
        project_dir, {"type": "phase_reopened", "phase_id": phase_id, "reason": reason}, guard=guard
    )
