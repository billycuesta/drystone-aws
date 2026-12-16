"""Snapshot impact analysis and phase revalidation after a new full snapshot."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from drystone.core.evidence import SnapshotManifest
from drystone.logbook.citations import (
    MANIFEST_KEY,
    Citation,
    SnapshotCitation,
    _read_regular,
    read_snapshot_entry,
)
from drystone.logbook.models import Finding, ItemReviewed, SnapshotCollected
from drystone.logbook.store import FindingState, LogbookView, append, read_logbook
from drystone.mcp.audit_identity import resolve_audit_identity
from drystone.mcp.i18n import engine_text
from drystone.mcp.predefined_findings import (
    INACTIVE_USERS,
    PASSWORD_POLICY_EVIDENCE,
    WEAK_PASSWORD_POLICY,
    assess_category,
    password_policy_citation,
    policy_weaknesses_changed,
    predefined_sources,
)
from drystone.phases.models import Phase
from drystone.phases.progress import (
    PointState,
    _catalog,
    _historical_snapshot_view,
    get_point_state,
    phases_with_later_evidence,
)
from drystone.project.compare import snapshot_entries_equal
from drystone.project.models import resolve_project_language
from drystone.project.snapshots import SnapshotView, current_snapshot
from drystone.project.store import ProjectError, load_project


@dataclass(frozen=True)
class SnapshotImpact:
    point_ids: tuple[tuple[str, str], ...]
    phase_ids: tuple[str, ...]

    @property
    def point_count(self) -> int:
        return len(self.point_ids)

    @property
    def phase_count(self) -> int:
        return len(self.phase_ids)


@dataclass(frozen=True)
class AffectedPoint:
    phase_id: str
    item_id: str
    entry_id: str
    change: tuple[str, ...]
    required: bool


@dataclass(frozen=True)
class ApplySnapshotResult:
    snapshot: str
    affected: tuple[AffectedPoint, ...]
    marked_phases: tuple[str, ...]
    marked_findings: tuple[str, ...] = ()


def _effective_decision(view: LogbookView, entry_id: str | None):
    if entry_id is None:
        return None
    current = view.by_id(entry_id)
    if current is None or current.retracted:
        return None
    if not isinstance(current.entry, (ItemReviewed, Finding)):
        return None
    return current.entry


def _citation_changes(
    project_dir: Path, decision, view: SnapshotView, *, ignore: tuple[str, str] | None = None
) -> tuple[str, ...]:
    active_names = view.snapshot_names
    changes = []
    for citation in getattr(decision, "citations", ()):
        if not isinstance(citation, SnapshotCitation) or citation.snapshot in active_names:
            continue
        pair = (citation.key, citation.region)
        if pair == ignore:
            continue
        if pair == (MANIFEST_KEY, "global"):
            summary = view.get(("iam/account_summary", "global"))
            if summary is None:
                changes.append("snapshot manifest: no current identity snapshot")
                continue
            try:
                old = SnapshotManifest.model_validate_json(
                    _read_regular(
                        project_dir,
                        ("snapshots", citation.snapshot, "manifest.json"),
                        max_bytes=65536,
                    )
                )
                new = SnapshotManifest.model_validate_json(
                    _read_regular(
                        project_dir, ("snapshots", summary[1], "manifest.json"), max_bytes=65536
                    )
                )
            except (OSError, ValueError):
                changes.append("snapshot manifest: unavailable or invalid")
                continue
            if (old.account_id, old.partition, old.collected_by) != (
                new.account_id,
                new.partition,
                new.collected_by,
            ):
                changes.append("snapshot manifest: audit identity or account changed")
            continue
        latest = view.get(pair)
        if latest is None:
            changes.append(f"{citation.key} in {citation.region}: removed from current snapshot")
            continue
        current_entry, _ = latest
        old_entry = read_snapshot_entry(project_dir, citation)
        if old_entry is None:
            changes.append(f"{citation.key} in {citation.region}: cited entry is unavailable")
        elif not snapshot_entries_equal(old_entry, current_entry):
            details = []
            if old_entry.status != current_entry.status:
                details.append(f"status {old_entry.status.value} -> {current_entry.status.value}")
            normalized_old = old_entry.model_copy(update={"status": current_entry.status})
            if not snapshot_entries_equal(normalized_old, current_entry):
                details.append("data changed")
            changes.append(f"{citation.key} in {citation.region}: " + ", ".join(details))
    return tuple(changes)


def _load_view(project_dir: Path) -> SnapshotView | None:
    return current_snapshot(project_dir)


def _point_decisions(
    project_dir: Path, view: LogbookView, catalog: tuple[Phase, ...], snapshot_view
):
    for phase in catalog:
        for item in phase.items:
            result = get_point_state(
                item,
                view,
                project_dir,
                phases=catalog,
                current_snapshot_view=snapshot_view,
            )
            decision = _effective_decision(view, result.entry_id)
            yield phase, item, result, decision


def snapshot_impact(
    project_dir: Path, *, phases=None, current_snapshot_view: SnapshotView | None = None
) -> SnapshotImpact:
    """Count currently decided points/phases that cite snapshot evidence."""
    catalog = _catalog(phases)
    logbook = read_logbook(project_dir)
    snapshot_view = (
        current_snapshot_view if current_snapshot_view is not None else _load_view(project_dir)
    )
    affected = set()
    for phase, item, _result, decision in _point_decisions(
        project_dir, logbook, catalog, snapshot_view
    ):
        if decision is not None and any(
            isinstance(citation, SnapshotCitation) for citation in decision.citations
        ):
            affected.add((phase.id, item.id))
    point_ids = tuple(sorted(affected))
    phase_ids = tuple(sorted({phase_id for phase_id, _ in point_ids}))
    return SnapshotImpact(point_ids, phase_ids)


def _latest_full(logbook: LogbookView) -> SnapshotCollected | None:
    return max(
        (
            entry
            for entry in logbook.entries
            if isinstance(entry, SnapshotCollected) and entry.kind == "full"
        ),
        key=lambda entry: (entry.captured_at or entry.ts, entry.seq),
        default=None,
    )


def _cited_policy(citations: tuple[Citation, ...]) -> SnapshotCitation | None:
    return next(
        (
            citation
            for citation in citations
            if isinstance(citation, SnapshotCitation)
            and (citation.key, citation.region) == PASSWORD_POLICY_EVIDENCE
        ),
        None,
    )


def _policy_baseline(
    project_dir: Path, logbook: LogbookView, state: FindingState
) -> SnapshotCitation | None:
    basis = state.citation_entry
    if (citation := _cited_policy(basis.citations)) is not None:
        return citation
    if basis is state.revalidation:
        # An explicit revalidation can use a declaration instead of citing the policy.
        # Compare later snapshots with the policy available at that decision, not the
        # original proposal, so unchanged evidence does not undo the auditor's review.
        snapshots = tuple(
            entry
            for entry in logbook.entries
            if isinstance(entry, SnapshotCollected) and entry.seq < basis.seq
        )
        full = next((entry for entry in reversed(snapshots) if entry.kind == "full"), None)
        if full is not None:
            complements = tuple(
                entry.snapshot
                for entry in snapshots
                if entry.kind == "complement" and entry.parent == full.snapshot
            )
            try:
                history = _historical_snapshot_view(project_dir, full, complements)
            except (OSError, ValueError):
                pass
            else:
                observed = history.get(PASSWORD_POLICY_EVIDENCE)
                if observed is not None and (citation := password_policy_citation(observed[1])):
                    return citation
    return _cited_policy(state.proposal.citations)


def _predefined_policy_changes(
    project_dir: Path, logbook: LogbookView, state: FindingState, view: SnapshotView
) -> tuple[str, ...]:
    latest = view.get(PASSWORD_POLICY_EVIDENCE)
    if latest is None:
        return ()
    baseline = _policy_baseline(project_dir, logbook, state)
    current = password_policy_citation(latest[1])
    if baseline is None or current is None or baseline == current:
        return ()
    if policy_weaknesses_changed(
        read_snapshot_entry(project_dir, baseline), read_snapshot_entry(project_dir, current)
    ):
        try:
            project = load_project(project_dir.name, base=project_dir.parent)
        except ProjectError:
            language = resolve_project_language()
        else:
            language = resolve_project_language(project.language)
        return (
            engine_text(
                "predefined.weak_password_policy.revalidation",
                language,
                key=baseline.key,
                region=baseline.region,
            ),
        )
    return ()


def _predefined_iam_changes(
    project_dir: Path,
    logbook: LogbookView,
    state: FindingState,
    view: SnapshotView,
    history: dict[tuple[str, ...], SnapshotView | None],
) -> tuple[str, ...]:
    category = state.proposal.category
    # Acceptance may supply additional citations, but it does not recompute affected users.
    decision = state.revalidation or state.proposal
    snapshots = tuple(
        entry
        for entry in logbook.entries
        if isinstance(entry, SnapshotCollected) and entry.seq < decision.seq
    )
    full = next((entry for entry in reversed(snapshots) if entry.kind == "full"), None)
    if full is None:
        return ()
    complements = tuple(
        entry.snapshot
        for entry in snapshots
        if entry.kind == "complement" and entry.parent == full.snapshot
    )
    family = (full.snapshot, *complements)
    if family not in history:
        try:
            history[family] = _historical_snapshot_view(project_dir, full, complements)
        except (OSError, ValueError):
            history[family] = None
    historical = history[family]
    if historical is None:
        return ()
    try:
        project = load_project(project_dir.name, base=project_dir.parent)
    except ProjectError:
        project = None
    original_caller = current_caller = None
    if category == INACTIVE_USERS and project is not None:
        original_caller = resolve_audit_identity(
            project_dir, project, logbook=logbook, before_seq=decision.seq
        )
        current_caller = resolve_audit_identity(project_dir, project, logbook=logbook)
    before, _ = assess_category(project_dir, historical, category, original_caller)
    if state.revalidation is None and not before.affected:
        return ()  # The original proposal was positive; its saved basis is unreadable now.
    after, _ = assess_category(project_dir, view, category, current_caller)
    if not after.changed_from(before):
        return ()
    language = resolve_project_language(project.language if project is not None else None)
    return (engine_text("predefined.iam.revalidation", language),)


class _SkipMark(ValueError):
    pass


def _mark_findings(
    project_dir: Path, logbook: LogbookView, full: SnapshotCollected, snapshot_view: SnapshotView
) -> tuple[str, ...]:
    affected = []
    iam_history = {}
    for finding_id, state in logbook.findings().items():
        basis = state.citation_entry
        if basis.seq >= full.seq:
            continue
        predefined_policy = state.proposal.category == WEAK_PASSWORD_POLICY
        if state.proposal.origin == "engine_proposed" and (
            sources := predefined_sources(state.proposal.category)
        ):
            # The category's semantic comparison distinguishes coverage loss from a fix.
            if state.proposal.category == INACTIVE_USERS:
                sources = (*sources, "iam/account_summary")
            other_citations = tuple(
                cite
                for cite in basis.citations
                if not (
                    isinstance(cite, SnapshotCitation)
                    and cite.region == "global"
                    and cite.key in sources
                )
            )
            changes = _citation_changes(
                project_dir, basis.model_copy(update={"citations": other_citations}), snapshot_view
            ) + _predefined_iam_changes(project_dir, logbook, state, snapshot_view, iam_history)
        else:
            changes = _citation_changes(
                project_dir,
                basis,
                snapshot_view,
                ignore=PASSWORD_POLICY_EVIDENCE if predefined_policy else None,
            )
            if predefined_policy:
                changes += _predefined_policy_changes(project_dir, logbook, state, snapshot_view)
        if not changes:
            continue
        if state.snapshot_mark is None:

            def guard(locked: LogbookView, expected_id=finding_id, expected_basis=basis) -> None:
                current = locked.findings().get(expected_id)
                if (
                    _latest_full(locked) != full
                    or current is None
                    or current.snapshot_mark is not None
                    or current.citation_entry != expected_basis
                ):
                    raise _SkipMark()

            try:
                append(
                    project_dir,
                    {
                        "type": "finding_to_revalidate",
                        "finding_id": finding_id,
                        "snapshot": full.snapshot,
                        "changes": changes,
                    },
                    guard=guard,
                )
            except _SkipMark:
                continue
        # Keep the mark dormant for a discarded proposal in case the auditor undoes it.
        if state.discard is None:
            affected.append(finding_id)
    return tuple(affected)


def apply_new_snapshot(
    project_dir: Path, *, phases=None, current_snapshot_view: SnapshotView | None = None
) -> ApplySnapshotResult | None:
    """Report later evidence and append revalidation marks without rewriting findings."""
    catalog = _catalog(phases)
    logbook = read_logbook(project_dir)
    latest_full = _latest_full(logbook)
    if latest_full is None:
        return None
    snapshot_view = (
        current_snapshot_view if current_snapshot_view is not None else _load_view(project_dir)
    )
    if snapshot_view is None:
        return ApplySnapshotResult(latest_full.snapshot, (), ())

    affected = []
    for phase, item, result, decision in _point_decisions(
        project_dir, logbook, catalog, snapshot_view
    ):
        if result.state is not PointState.revalidate or decision is None:
            continue
        changes = _citation_changes(project_dir, decision, snapshot_view)
        if changes:
            affected.append(AffectedPoint(phase.id, item.id, decision.id, changes, item.required))

    marked = phases_with_later_evidence(
        project_dir, logbook, phases=catalog, current_snapshot_view=snapshot_view
    )
    marked_findings = _mark_findings(project_dir, logbook, latest_full, snapshot_view)
    return ApplySnapshotResult(latest_full.snapshot, tuple(affected), marked, marked_findings)
