"""Shared capture, region scope, and snapshot review helpers."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Protocol

from drystone.cli import actions
from drystone.cli.style import sanitize_text
from drystone.collect import CollectionContext
from drystone.collect.aws import default_collectors
from drystone.core.evidence import CollectionStatus
from drystone.core.runlog import current_runlog
from drystone.facts.labels import INVENTORY_LABELS
from drystone.logbook.models import SnapshotCollected
from drystone.logbook.store import append, read_logbook
from drystone.mcp.i18n import engine_text
from drystone.phases.loader import get_phase, list_phases
from drystone.phases.models import Phase
from drystone.phases.progress import PhaseStatus, phase_status, start_phase
from drystone.project.coverage import (
    CoverageLine,
    CoverageSummary,
    block_affected_points,
    propose_client_request,
    summarize_coverage,
)
from drystone.project.models import ProjectModel, resolve_project_language
from drystone.project.revalidation import apply_new_snapshot, snapshot_impact
from drystone.project.snapshots import current_snapshot, retry_snapshot, take_snapshot
from drystone.project.store import project_dir, save_regions


def _catalog(phases: Iterable[Phase] | None) -> tuple[Phase, ...]:
    if phases is not None:
        return tuple(phases)
    return tuple(get_phase(info.id) for info in list_phases() if info.available)


def _latest_full(view):
    return next(
        (
            entry
            for entry in reversed(view.entries)
            if isinstance(entry, SnapshotCollected) and entry.kind == "full"
        ),
        None,
    )


def snapshot_summary(project_directory) -> tuple[str, str | None]:
    """Return the Project summary line and an optional unreadable-snapshot warning."""
    try:
        logbook = read_logbook(project_directory)
        full = _latest_full(logbook)
        if full is None:
            return "Snapshot: none yet", None
        view = current_snapshot(project_directory)
        if view is None:
            raise ValueError("full snapshot is unavailable")
        missing = sum(
            entry.status is not CollectionStatus.collected for entry, _source in view.values()
        )
        return (
            f"Snapshot: {full.snapshot} · {len(full.regions)} regions · {missing} not collected",
            None,
        )
    except Exception as exc:  # noqa: BLE001 - preserve project access when snapshots are unreadable
        current_runlog().exception(exc)
        return "Snapshot: unavailable", f"Snapshot could not be read: {sanitize_text(str(exc))}"


_UNSET = object()


class ProjectAccountMismatch(ValueError):
    """The selected AWS identity does not belong to the saved project."""

    def __init__(self, expected: str, actual: str) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(f"Account mismatch: project {expected}, current {actual}.")


def verify_project_account(session_factory, project: ProjectModel):
    """Resolve the AWS identity and verify it belongs to the saved project."""
    if project.imported:
        raise ValueError(
            engine_text("transfer.imported_project", resolve_project_language(project.language))
        )
    session = session_factory(project.profile)
    identity = actions.resolve_identity(session)
    if identity.account_id != project.account_id:
        raise ProjectAccountMismatch(project.account_id, identity.account_id)
    return session, identity


def build_collection_context(project, session, identity, clock, regions=None) -> CollectionContext:
    """Build a collection context for the confirmed scope."""
    return CollectionContext(
        session=session,
        account_id=project.account_id,
        partition=identity.partition,
        regions=tuple(project.regions if regions is None else regions),
        profile=project.profile,
        collected_by=identity.arn,
        clock=clock,
    )


def calculate_snapshot_impact(directory, phases, current_snapshot_view):
    """Calculate impact against an already-loaded snapshot view."""
    return snapshot_impact(directory, phases=phases, current_snapshot_view=current_snapshot_view)


def load_snapshot_baseline(directory):
    """Load the current snapshot baseline for capture preflight."""
    return current_snapshot(directory)


def take_inventory_snapshot(directory, context, *, progress=None):
    """Collect and seal the inventory step."""
    return take_snapshot(directory, context, kind="inventory", progress=progress)


def take_full_snapshot(directory, context, inventory_name, *, progress=None):
    """Collect and seal the full snapshot linked to its confirmed inventory."""
    return take_snapshot(
        directory,
        context,
        collectors=default_collectors(),
        kind="full",
        inventory_snapshot=inventory_name,
        progress=progress,
    )


def revalidate_snapshot(directory, phases, current_snapshot_view):
    """Apply the shared snapshot revalidation rules to a loaded current view."""
    return apply_new_snapshot(directory, phases=phases, current_snapshot_view=current_snapshot_view)


def retry_snapshot_step(directory, full_name, context, *, progress=None, pairs=None):
    """Collect and seal a failed-collector complement, limited to `pairs` when given."""
    return retry_snapshot(directory, full_name, context, progress=progress, pairs=pairs)


def has_retryable_failures(project_directory, *, current_snapshot_view=_UNSET) -> bool:
    """Whether the latest full snapshot family has failures eligible for retry."""
    logbook = read_logbook(project_directory)
    full = _latest_full(logbook)
    if full is None:
        return False
    view = (
        current_snapshot(project_directory)
        if current_snapshot_view is _UNSET
        else current_snapshot_view
    )
    if view is None:
        return False
    inventory_name = full.inventory_snapshot
    return any(
        entry.status is not CollectionStatus.collected and source != inventory_name
        for entry, source in view.values()
    )


def _render_counts(counts, *, nonzero_only=False) -> str:
    rendered = []
    for key, count in sorted(
        counts.items(), key=lambda item: (item[1] is None, -(item[1] or 0), item[0])
    ):
        fallback = key.removeprefix("inventory/").replace("_", " ")
        label = INVENTORY_LABELS.get(key)
        singular = label.singular if label is not None else fallback
        plural = label.plural if label is not None else fallback
        if count is None:
            rendered.append(f"{plural}: incomplete")
            continue
        if nonzero_only and count == 0:
            continue
        rendered.append(f"{count} {singular if count == 1 else plural}")
    return ", ".join(rendered)


def inventory_summary_lines(proposal) -> tuple[str, ...]:
    """Return a readable inventory summary."""
    lines = []
    non_default = getattr(proposal, "non_default_regional_counts", proposal.regional_counts)
    if proposal.active_regions:
        for region in proposal.active_regions:
            counts = _render_counts(non_default.get(region, {}), nonzero_only=True)
            lines.append(
                f"{sanitize_text(region)}: {sanitize_text(counts or 'no non-default resources')}"
            )
    else:
        lines.append("No active regions were proposed.")
    if proposal.empty_regions:
        lines.append(
            f"{len(proposal.empty_regions)} regions with only AWS defaults: "
            f"{', '.join(proposal.empty_regions)}"
        )
    if proposal.incomplete_regions:
        lines.append(f"Incomplete (could not look): {', '.join(proposal.incomplete_regions)}")
    lines.append(f"Not enabled: {len(proposal.not_enabled_regions)}")
    global_counts = _render_counts(proposal.global_counts)
    lines.append(f"Global: {global_counts or 'no counts'}")
    return tuple(lines)


def inventory_region_detail(proposal, region: str) -> str | None:
    """Format one on-demand inventory detail with the shared human labels."""
    counts = proposal.regional_counts.get(region)
    if counts is None:
        return None
    rendered = _render_counts(counts, nonzero_only=True)
    return f"Inventory · {sanitize_text(region)}: {sanitize_text(rendered or 'no resources')}"


def proposed_regions(project: ProjectModel, proposal) -> tuple[str, ...]:
    """Combine active inventory regions with previously confirmed enabled regions."""
    enabled = set(proposal.enabled_regions)
    previous = (region for region in project.regions if region in enabled)
    return tuple(dict.fromkeys((*proposal.active_regions, *previous)))


def proposed_region_reasons(
    project: ProjectModel, proposal
) -> dict[str, tuple[int | None, tuple[str, ...], bool]]:
    """For each proposed region return the resource total, main types and prior-scope flag."""
    active = set(proposal.active_regions)
    previously_confirmed = set(project.regions).intersection(proposal.enabled_regions)
    reasons = {}
    for region in proposed_regions(project, proposal):
        if region in active:
            counts = proposal.regional_counts.get(region, {})
            positive = sorted(
                ((key, count) for key, count in counts.items() if count),
                key=lambda item: (-item[1], item[0]),
            )
            total = sum(count for _, count in positive)
            types = tuple(key for key, _ in positive[:3])
        else:
            total, types = None, ()
        reasons[region] = total, types, region in previously_confirmed
    return reasons


def validate_region_selection(session, identity, proposal, regions):
    """Validate account availability and report enabled-region exclusions separately."""
    selected = tuple(regions)
    if not selected:
        raise ValueError("at least one region is required")
    validated = tuple(actions.validate_regions_available(selected, session, identity.partition))
    enabled = set(proposal.enabled_regions)
    disabled = tuple(region for region in validated if region not in enabled)
    return validated, disabled


def record_scope_decision(
    project: ProjectModel, proposal_regions, regions, *, base
) -> ProjectModel:
    """Append the auditor decision before saving its region scope."""
    proposed, confirmed = set(proposal_regions), set(regions)
    added = sorted(confirmed - proposed)
    removed = sorted(proposed - confirmed)

    def describe(values: list[str]) -> str:
        return ", ".join(values) if values else "none"

    text = (
        f"Confirmed regions: {', '.join(regions)}. "
        f"Added: {describe(added)}. Removed: {describe(removed)}."
    )
    directory = project_dir(project.slug, base=base)
    append(
        directory,
        {
            "type": "scope_decision",
            "text": text,
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    return save_regions(project.slug, regions, base=base)


def _phase_one_ids(line: CoverageLine, catalog: tuple[Phase, ...]) -> tuple[str, ...]:
    phase = next((candidate for candidate in catalog if candidate.id == "phase-1"), None)
    if phase is None:
        return ()
    affected = set(line.affected_points)
    return tuple(item.id for item in phase.items if item.id in affected)


@dataclass(frozen=True)
class _CoverageGroup:
    key: str
    status: CollectionStatus
    regions: tuple[str, ...]
    api_actions: tuple[str, ...]
    reasons: tuple[str, ...]
    affected_points: tuple[str, ...]
    required_points: tuple[str, ...]
    action_line: CoverageLine
    request_line: CoverageLine
    members: tuple[CoverageLine, ...]


@dataclass(frozen=True)
class CoverageReview:
    summary: CoverageSummary
    groups: tuple[_CoverageGroup, ...]
    lines: tuple[str, ...]


def _line_reason(line: CoverageLine) -> str:
    return (
        "; ".join(part for part in (line.error_code, line.error_message) if part)
        or line.status.value
    )


def _group_coverage(lines: Iterable[CoverageLine]) -> tuple[_CoverageGroup, ...]:
    grouped: dict[tuple[str, CollectionStatus], list[CoverageLine]] = {}
    for line in lines:
        grouped.setdefault((line.key, line.status), []).append(line)

    result = []
    for (key, status), members in sorted(
        grouped.items(), key=lambda pair: (pair[0][0], pair[0][1].value)
    ):
        members.sort(key=lambda line: line.region)
        regions = tuple(dict.fromkeys(line.region for line in members))
        actions_text = tuple(
            dict.fromkeys(action for line in members for action in line.api_actions)
        )
        reasons = tuple(dict.fromkeys(_line_reason(line) for line in members))
        required = tuple(dict.fromkeys(point for line in members for point in line.required_points))
        affected = tuple(
            dict.fromkeys(
                (*required, *(point for line in members for point in line.affected_points))
            )
        )
        action_line = replace(
            members[0],
            region=", ".join(regions),
            error_code=None,
            error_message="; ".join(reasons),
            api_actions=actions_text,
            affected_points=affected,
            required_points=required,
        )
        result.append(
            _CoverageGroup(
                key,
                status,
                regions,
                actions_text,
                reasons,
                affected,
                required,
                action_line,
                members[0],
                tuple(members),
            )
        )
    return tuple(result)


def prepare_coverage_review(
    current_snapshot_view, catalog: tuple[Phase, ...], *, inventory_name: str | None = None
) -> CoverageReview:
    """Create grouped coverage and its safe display lines."""
    summary = summarize_coverage(current_snapshot_view, phases=catalog)
    groups = _group_coverage(summary.lines)
    statuses = [status for status in CollectionStatus if status is not CollectionStatus.collected]
    lines = [
        "Coverage totals: "
        + ", ".join(f"{status.value}={summary.totals.get(status.value, 0)}" for status in statuses)
    ]
    if not summary.lines:
        lines.append("No non-collected evidence.")
    else:
        for group in groups:
            actions_text = ", ".join(group.api_actions) or "none listed"
            reasons = "; ".join(group.reasons)
            region_word = "region" if len(group.regions) == 1 else "regions"
            lines.append(
                "  "
                + sanitize_text(
                    f"{group.key} · {group.status.value} · IAM actions: {actions_text} · "
                    f"{len(group.regions)} {region_word}: {', '.join(group.regions)} · "
                    f"Reason: {reasons}"
                    + (
                        " (inventory; fix by taking a new snapshot)"
                        if inventory_name is not None
                        and any(line.source_snapshot == inventory_name for line in group.members)
                        else ""
                    )
                )
            )
            if group.affected_points:
                lines.append(
                    "    Affected points (required first): " + ", ".join(group.affected_points)
                )
    return CoverageReview(summary, groups, tuple(lines))


def block_coverage_points(directory, group: _CoverageGroup, phase_one, catalog):
    """Apply the shared guarded blocking operation to a confirmed coverage group."""
    return block_affected_points(directory, group.action_line, phase_one, phases=catalog)


def propose_coverage_client_request(group: _CoverageGroup) -> dict:
    """Build the auditor-facing request only after a group action is selected."""
    point_id = group.required_points[0] if group.required_points else group.affected_points[0]
    proposal = propose_client_request(group.request_line, point_id, members=group.members)
    proposal["confirmed_by_auditor"] = True
    return proposal


def record_coverage_client_request(directory, proposal: dict) -> None:
    """Persist an explicitly selected coverage client request."""
    append(directory, proposal)


_COVERAGE_REVIEW_ENDED = "Coverage review ended; snapshots remain sealed and recorded."
_COVERAGE_ACTIONS = (
    ("Mark affected points blocked", "block"),
    ("Record a client request", "request"),
    ("Both", "both"),
    ("Skip", "skip"),
)


class CoverageReviewAdapter(Protocol):
    async def review(self, summary_lines: tuple[str, ...]) -> bool | None: ...

    async def confirm(self, question: str) -> bool | None: ...

    async def choose(
        self,
        question: str,
        group: _CoverageGroup,
        options: tuple[tuple[str, str], ...],
    ) -> str | None: ...

    async def say(self, message: str) -> None: ...

    async def ok(self, message: str) -> None: ...

    async def error(self, message: str) -> None: ...

    async def proposed_request(self, question: str, why: str) -> None: ...


async def review_coverage_actions(
    directory,
    groups: tuple[_CoverageGroup, ...],
    catalog: tuple[Phase, ...],
    adapter: CoverageReviewAdapter,
    *,
    summary_lines: tuple[str, ...] = (),
) -> bool:
    """Run the one shared coverage-decision flow through an interaction adapter."""
    actionable = tuple(group for group in groups if group.affected_points)
    if not actionable:
        return False
    review = await adapter.review(summary_lines)
    if review is None:
        await adapter.say(_COVERAGE_REVIEW_ENDED)
        return False
    if not review:
        return False

    phase_status_checked = False
    phase_status_value = None
    phase_closed_message_shown = False
    phase1_start_asked = False
    phase1_start_declined = False
    changed = False

    for group in actionable:
        phase_one = _phase_one_ids(group.action_line, catalog)
        can_block = False
        if phase_one and not phase1_start_declined:
            if not phase_status_checked:
                phase_status_value = phase_status(
                    "phase-1", read_logbook(directory), phases=catalog
                )
                phase_status_checked = True
            can_block = phase_status_value in {
                PhaseStatus.in_progress,
                PhaseStatus.not_started,
            }
            if not can_block and not phase_closed_message_shown:
                await adapter.error("Phase 1 is closed; blocking requires it to be in progress.")
                phase_closed_message_shown = True

        options = _COVERAGE_ACTIONS if can_block else _COVERAGE_ACTIONS[1:2] + _COVERAGE_ACTIONS[3:]
        action = await adapter.choose(
            f"Actions for {group.key} · {group.status.value}", group, options
        )
        if action is None:
            await adapter.say(_COVERAGE_REVIEW_ENDED)
            return changed
        if action == "skip":
            continue

        should_block = action in {"block", "both"}
        should_request = action in {"request", "both"}
        if should_block and can_block:
            if phase_status_value is PhaseStatus.not_started and not phase1_start_asked:
                phase1_start_asked = True
                start = await adapter.confirm("Start phase 1 now?")
                if start is None:
                    await adapter.say(_COVERAGE_REVIEW_ENDED)
                    return changed
                if not start:
                    phase1_start_declined = True
                    can_block = False
                    await adapter.say("Blocking skipped; phase 1 remains not started.")
                else:
                    try:
                        start_phase(directory, "phase-1", phases=catalog)
                        phase_status_value = PhaseStatus.in_progress
                        changed = True
                    except Exception as exc:  # noqa: BLE001 - keep request actions available
                        phase1_start_declined = True
                        can_block = False
                        current_runlog().exception(exc)
                        await adapter.error(f"Could not start phase 1: {sanitize_text(str(exc))}")
            if can_block:
                try:
                    block_coverage_points(directory, group, phase_one, catalog)
                    changed = True
                    await adapter.ok("Selected phase 1 points were marked blocked.")
                except Exception as exc:  # noqa: BLE001 - preserve other review actions
                    current_runlog().exception(exc)
                    await adapter.error(f"Could not mark points blocked: {sanitize_text(str(exc))}")

        if should_request:
            proposal = propose_coverage_client_request(group)
            await adapter.proposed_request(proposal["question"], proposal["why"])
            record_coverage_client_request(directory, proposal)
            changed = True
            await adapter.ok("Client request recorded.")

    return changed
