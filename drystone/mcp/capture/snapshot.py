"""Run the shared snapshot engine and persist a safe projection of its results."""

import os
from datetime import UTC, datetime
from pathlib import Path

from drystone.cli import actions
from drystone.cli.project_snapshot import (
    ProjectAccountMismatch,
    _catalog,
    _latest_full,
    build_collection_context,
    load_snapshot_baseline,
    retry_snapshot_step,
    revalidate_snapshot,
    take_full_snapshot,
    verify_project_account,
)
from drystone.collect import CollectionProgress
from drystone.collect.errors import SERVICE_DISABLED_CODES
from drystone.core.evidence import CollectionStatus, load_snapshot
from drystone.logbook.models import SnapshotCollected
from drystone.logbook.store import read_logbook
from drystone.mcp.auto_items import address_identity
from drystone.mcp.capture.jobs import (
    CollectionResult,
    InventoryResult,
    JobStore,
    SnapshotTarget,
)
from drystone.mcp.i18n import engine_text
from drystone.mcp.predefined_findings import propose_predefined_findings
from drystone.project.coverage import summarize_coverage
from drystone.project.models import ProjectModel, resolve_project_language
from drystone.project.snapshots import SnapshotView
from drystone.project.store import load_project, project_dir

_CONFIRM_REGIONS = "Confirm regions for the latest inventory before starting a full snapshot."
_NO_RETRY = "No collection gaps that a retry can help with."
_NOT_ENABLED_CODES = SERVICE_DISABLED_CODES | {
    "OptInRequiredException",
    "RegionDisabled",
    "RegionDisabledException",
    "RegionNotEnabled",
    "RegionNotEnabledException",
    "RegionNotOptedIn",
}


def retry_worthy(status: CollectionStatus, error_code: str | None) -> bool:
    """Classify a full-snapshot gap for MCP guidance, not engine collector selection."""
    # The engine stores exhausted throttling retries with status 'error'.
    return status is CollectionStatus.error and error_code not in _NOT_ENABLED_CODES


def repeated_gaps(directory: Path, view: SnapshotView) -> frozenset[tuple[str, str]]:
    """Return (key, region) gaps whose last two attempts failed with the same status and code."""
    snapshots = sorted(
        (load_snapshot(directory / "snapshots" / name) for name in view.snapshot_names),
        key=lambda snapshot: snapshot.manifest.started_at,
    )
    attempts: dict[tuple[str, str], list[tuple[CollectionStatus, str | None]]] = {}
    for snapshot in snapshots:
        for entry in snapshot.entries:
            pair = (entry.key, entry.region)
            attempts.setdefault(pair, []).append((entry.status, entry.error_code))
    return frozenset(
        pair
        for pair, history in attempts.items()
        if len(history) >= 2
        and history[-1] == history[-2]
        and history[-1][0] is not CollectionStatus.collected
    )


def full_target(directory: Path, store: JobStore, project: ProjectModel) -> SnapshotTarget | str:
    """Bind the full job to the latest inventory and its recorded region decision (under lock)."""
    job = store.latest_locked(kind="inventory")
    if (
        job is None
        or job.status != "completed"
        or not isinstance(job.result, InventoryResult)
        or job.result.account_id != project.account_id
        or not job.confirmed_regions
        or job.confirmed_regions != project.regions
    ):
        return _CONFIRM_REGIONS
    latest = next(
        (
            entry
            for entry in reversed(read_logbook(directory).entries)
            if isinstance(entry, SnapshotCollected) and entry.kind == "inventory"
        ),
        None,
    )
    if latest is None or latest.snapshot != job.result.snapshot:
        return _CONFIRM_REGIONS
    return SnapshotTarget(
        account_id=project.account_id,
        profile=project.profile,
        partition=project.partition,
        regions=job.confirmed_regions,
        inventory=latest.snapshot,
    )


def retryable_pairs(
    directory: Path, view: SnapshotView, inventory: str | None
) -> frozenset[tuple[str, str]]:
    """Gaps a retry may relaunch: not from the inventory, not repeated, and worth a retry."""
    repeated = repeated_gaps(directory, view)
    return frozenset(
        pair
        for pair, (entry, source) in view.items()
        if source != inventory
        and pair not in repeated
        and (
            entry.status is CollectionStatus.access_denied
            or retry_worthy(entry.status, entry.error_code)
        )
    )


def retry_target(directory: Path, _store: JobStore, project: ProjectModel) -> SnapshotTarget | str:
    """Select the latest full snapshot only if its family still has retryable gaps."""
    full = _latest_full(read_logbook(directory))
    if full is None:
        return _NO_RETRY
    view = load_snapshot_baseline(directory)
    if view is None or not retryable_pairs(directory, view, full.inventory_snapshot):
        return _NO_RETRY
    return SnapshotTarget(
        account_id=project.account_id,
        profile=project.profile,
        partition=project.partition,
        regions=full.regions,
        inventory=full.inventory_snapshot,
        full=full.snapshot,
    )


def run_snapshot(
    slug: str,
    root: Path,
    job_id: str,
    *,
    session_factory: actions.SessionFactory,
    verified: tuple | None = None,
) -> bool:
    """Run a full or complementary snapshot, with fresh STS in detached mode."""
    directory = project_dir(slug, base=root)
    store = JobStore(directory)
    job = store.read(job_id)
    if (
        job is None
        or job.kind not in {"full", "retry"}
        or job.status != "running"
        or job.pid != os.getpid()
        or job.target is None
    ):
        return False
    target = job.target
    projection = None
    marked_findings = None
    try:
        project = load_project(slug, base=root)
        if project.imported:
            raise ValueError(
                engine_text("transfer.imported_project", resolve_project_language(project.language))
            )
        session, identity = verified or verify_project_account(session_factory, project)
        if identity.account_id != target.account_id or identity.partition != target.partition:
            raise ProjectAccountMismatch(target.account_id, identity.account_id)
        prepare = full_target if job.kind == "full" else retry_target
        with store.locked():
            current = prepare(directory, store, load_project(slug, base=root))
            if current != target or project.profile != target.profile:
                store.finish(job_id, "failed", failure="Scope changed; no snapshot was collected.")
                return False
        context = build_collection_context(
            project, session, identity, lambda: datetime.now(UTC), target.regions
        )
        before = None if target.full is None else load_snapshot_baseline(directory)

        def progress(update: CollectionProgress) -> None:
            # Completion of a collector run does not mean its evidence was collected.
            line = f"Collector runs finished: {update.completed}/{update.total}"
            if update.completed:
                line += f" (last: {update.collector} in {update.region})"
            store.append_progress(job_id, (line,))

        if target.full is None:
            result = take_full_snapshot(directory, context, target.inventory, progress=progress)
        else:
            if before is None or target.full not in before.snapshot_names:
                raise ValueError("retry parent is not in the current family")
            pairs = retryable_pairs(directory, before, target.inventory)
            result = retry_snapshot_step(
                directory, target.full, context, progress=progress, pairs=pairs
            )
        if result.signing.status == "failed":
            failure = "Snapshot was sealed, but configured signing failed. Check signing settings."
        else:
            store.append_progress(
                job_id,
                (f"Sealed snapshot recorded: {result.name} (signing: {result.signing.status})",),
            )
            view = load_snapshot_baseline(directory)
            if view is None or result.name not in view.snapshot_names:
                raise ValueError("snapshot is not in the current family")
            phases = _catalog(None)
            revalidation = None
            if target.full is None:
                try:
                    address_identity(directory)
                except (OSError, ValueError):
                    # An unavailable logbook review must not fail sealed collection.
                    store.append_progress(
                        job_id, ("Could not record the audit identity in phase 1.",)
                    )
                revalidation = revalidate_snapshot(directory, phases, view)
                if revalidation is None or revalidation.snapshot != result.name:
                    raise ValueError("snapshot could not be revalidated")
                marked_findings = len(revalidation.marked_findings)
            summary = summarize_coverage(view, phases=phases)
            full_gaps = tuple(
                line for line in summary.lines if line.source_snapshot != target.inventory
            )
            repeated = repeated_gaps(directory, view)
            recovered = (
                tuple(
                    f"{key} ({region})"
                    for (key, region), (entry, source) in sorted(view.items())
                    if source == result.name
                    and entry.status is CollectionStatus.collected
                    and (key, region) in before
                    and before[key, region][0].status is not CollectionStatus.collected
                )
                if before is not None
                else ()
            )
            projection = CollectionResult(
                snapshot=result.name,
                signing=result.signing.status,
                collected=len(view) - len(summary.lines),
                gaps_by_status=summary.totals,
                retryable=sum(
                    retry_worthy(line.status, line.error_code)
                    and (line.key, line.region) not in repeated
                    for line in full_gaps
                ),
                affected_points=None if revalidation is None else len(revalidation.affected),
                marked_phases=None if revalidation is None else len(revalidation.marked_phases),
                recovered=recovered,
                still_failed=(
                    tuple(f"{line.key} ({line.region}): {line.status.value}" for line in full_gaps)
                    if before is not None
                    else ()
                ),
            )
    except ProjectAccountMismatch:
        failure = "Account mismatch: the worker did not collect a snapshot."
    except Exception:  # noqa: BLE001 - do not persist AWS responses or credential errors
        failure = "Snapshot collection or review failed. Check AWS access and project settings."

    if projection is not None and target.full is None:
        try:
            propose_predefined_findings(directory, project.language, snapshot_view=view)
        except (OSError, ValueError):
            store.append_progress(job_id, ("Could not record predefined finding proposals.",))
        if marked_findings is not None:
            # Completed snapshot_status retains this summary with the job's progress.
            store.append_progress(job_id, (f"Findings awaiting revalidation: {marked_findings}",))

    with store.locked():
        if projection is None:
            store.finish(job_id, "failed", failure=failure)
        else:
            store.finish(job_id, "completed", result=projection)
    return projection is not None
