"""Project-scoped MCP capture tools."""

import os
from collections.abc import Callable
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from drystone.ai.safety import CredentialLeakError
from drystone.cli import actions
from drystone.cli.project_snapshot import ProjectAccountMismatch, verify_project_account
from drystone.core.evidence import CollectionStatus, load_snapshot
from drystone.mcp.capture.inventory import run_inventory
from drystone.mcp.capture.jobs import (
    CollectionResult,
    InventoryResult,
    Job,
    JobStore,
    SnapshotTarget,
)
from drystone.mcp.capture.regions import region_reason_lines, register_region_confirmation
from drystone.mcp.capture.runner import spawn_capture
from drystone.mcp.capture.snapshot import (
    full_target,
    repeated_gaps,
    retry_target,
    retry_worthy,
    run_snapshot,
)
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _evidence_type_name, _safe_text, _wrapped
from drystone.privacy.gate import PrivacyLeakError
from drystone.project.models import ProjectModel, resolve_project_language
from drystone.project.snapshots import SnapshotInfo, SnapshotView, current_snapshot, list_snapshots
from drystone.project.store import load_project, project_dir

# A runner returns the worker PID, or None to run in this process (no subprocess).
CaptureRunner = Callable[[str, Path, str], int | None]
PrepareTarget = Callable[[Path, JobStore, ProjectModel], SnapshotTarget | str]


_GAP_LIMIT = 10
_GAP_FIELD_LIMIT = 160


def _safe_status_line(text: str, account_id: str) -> str:
    try:
        return _safe_text(text, account_id=account_id)
    except (PrivacyLeakError, CredentialLeakError):
        return "[redacted]"


def _gap_field(text: str | None, account_id: str) -> str:
    safe = _safe_status_line(" ".join((text or "not reported").split()), account_id)
    return safe if len(safe) <= _GAP_FIELD_LIMIT else safe[: _GAP_FIELD_LIMIT - 1] + "…"


def _gap_lines(
    view: SnapshotView,
    account_id: str,
    inventory: str | None,
    language: str,
    repeated: frozenset[tuple[str, str]],
) -> list[str]:
    gaps = sorted(
        (key, region, entry, source == inventory)
        for (key, region), (entry, source) in view.items()
        if entry.status is not CollectionStatus.collected
    )
    retryable = sum(
        not inventory_gap
        and (key, region) not in repeated
        and retry_worthy(entry.status, entry.error_code)
        for key, region, entry, inventory_gap in gaps
    )
    lines = [f"Retryable failures: {retryable}", f"Current snapshot gaps ({len(gaps)}):"]
    for key, region, entry, inventory_gap in gaps[:_GAP_LIMIT]:
        label = _gap_field(_evidence_type_name(key), account_id)
        code = _gap_field(entry.error_code, account_id)
        reason = _gap_field(entry.error_message, account_id)
        if inventory_gap:
            advice = "inventory gap; not part of a snapshot retry"
        elif entry.status is CollectionStatus.access_denied:
            advice = engine_text("capture.denied", language)
        elif (key, region) in repeated:
            advice = engine_text("capture.repeated_cause", language)
        elif retry_worthy(entry.status, entry.error_code):
            advice = engine_text("capture.retry_may_help", language)
        else:
            advice = engine_text("capture.retry_will_not_help", language)
        lines.append(
            f"  {label} ({_gap_field(key, account_id)}) | {region} | "
            f"{entry.status.value} | {code} | {reason} | {advice}"
        )
    if len(gaps) > _GAP_LIMIT:
        lines.append(f"  {len(gaps) - _GAP_LIMIT} more gaps not shown.")
    return lines


def _job_lines(job: Job, account_id: str, directory: Path, language: str) -> list[str]:
    lines = [f"Job: {job.id}", f"Kind: {job.kind}", f"Status: {job.status}"]
    if job.progress:
        lines.extend(("Progress (latest updates):", *job.progress))
    result = job.result
    interrupted = job.status == "interrupted" and job.kind in {"full", "retry"}
    if job.target is not None:
        if job.target.inventory is not None:
            label = "Inventory retained" if interrupted else "Inventory snapshot"
            lines.append(f"{label}: {job.target.inventory}")
        if job.target.full is not None:
            label = "Full snapshot retained" if interrupted else "Full snapshot"
            lines.append(f"{label}: {job.target.full}")
    if interrupted:
        lines.append(
            "The worker stopped before finishing the job. Collector progress can include gaps. "
            "Unsealed work is not available as evidence."
        )
    if isinstance(result, InventoryResult):
        proposed = ", ".join(result.proposed_regions) or engine_text("regions.none", language)
        lines.extend((f"Snapshot: {result.snapshot} (signing: {result.signing})", *result.summary))
        lines.append(f"{engine_text('regions.proposed', language)}: {proposed}")
        lines.extend(region_reason_lines(result, language))
        lines.append(
            engine_text("capture.region_total", language, count=len(result.enabled_regions))
        )
        lines.append("Gaps:")
        lines.extend(result.gaps or ("No inventory collection gaps reported.",))
    elif isinstance(result, CollectionResult) and job.status == "completed":
        gaps = ", ".join(f"{status}={count}" for status, count in result.gaps_by_status.items())
        lines.extend(
            (
                f"Snapshot: {result.snapshot} (signing: {result.signing})",
                f"Collected evidence entries: {result.collected}",
                engine_text("capture.entries_definition", language),
                f"Coverage gaps at job completion: {gaps}",
            )
        )
        view = current_snapshot(directory)
        if view is not None and result.snapshot in view.snapshot_names:
            inventory = job.target.inventory if job.target else None
            lines.extend(
                _gap_lines(view, account_id, inventory, language, repeated_gaps(directory, view))
            )
        else:
            lines.append("Current gap details are not available for this snapshot job.")
        if result.affected_points is not None:
            revalidation = f"Revalidation: {result.affected_points} affected points"
            if result.marked_phases is not None:
                noun = "phase" if result.marked_phases == 1 else "phases"
                revalidation += f", {result.marked_phases} {noun} with later evidence"
            lines.append(revalidation)
        if job.kind == "retry":
            lines.append(engine_text("capture.retry_scope", language))
            if job.target is not None and job.target.full is not None:
                lines.append(engine_text("capture.reference", language, snapshot=job.target.full))
            for label, entries in (
                ("Recovered", result.recovered),
                ("Still failed", result.still_failed),
            ):
                lines.append(f"{label} ({len(entries)}):")
                lines.extend(f"  {_gap_field(entry, account_id)}" for entry in entries[:_GAP_LIMIT])
                if len(entries) > _GAP_LIMIT:
                    lines.append(f"  {len(entries) - _GAP_LIMIT} more not shown.")
    else:
        if job.failure:
            lines.append(job.failure)
        scope = "inventory" if job.kind == "inventory" else "snapshot"
        lines.append(f"Gaps are unknown without a completed {scope}.")

    return lines


def _snapshot_gap_count(directory: Path, snapshot: SnapshotInfo) -> int:
    if snapshot.kind == "full":
        # Match the panel's full snapshot coverage, including any linked inventory and retries.
        view = current_snapshot(directory)
        if view is not None and snapshot.name in view.snapshot_names:
            return sum(entry.status is not CollectionStatus.collected for entry, _ in view.values())
    saved = load_snapshot(directory / "snapshots" / snapshot.name)
    return sum(entry.status is not CollectionStatus.collected for entry in saved.entries)


def _existing_snapshot_lines(directory: Path, language: str) -> list[str]:
    snapshots = list_snapshots(directory)
    if not snapshots:
        return []
    lines = []
    for kind in ("inventory", "full"):
        dated = (
            (info.started_at, info.name, info)
            for info in snapshots
            if info.kind == kind and info.started_at is not None
        )
        latest = max(dated, key=lambda item: item[:2], default=None)
        if latest is None:
            continue
        started_at, name, info = latest
        try:
            gaps = _snapshot_gap_count(directory, info)
        except (OSError, ValueError):
            gaps = engine_text("capture.gaps_unknown", language)
        lines.append(
            engine_text(
                "capture.snapshot",
                language,
                label=engine_text(f"capture.{kind}", language),
                name=name,
                date=started_at.date().isoformat(),
                regions=", ".join(info.regions) or engine_text("regions.none", language),
                gaps=gaps,
            )
        )
    return lines or [engine_text("capture.snapshots_unavailable", language)]


def register_capture_tools(
    server: MCPServer,
    slug: str,
    root: Path,
    *,
    session_factory: actions.SessionFactory | None = None,
    runner: CaptureRunner = spawn_capture,
) -> None:
    factory = session_factory or actions.boto3_session

    def launch_locked(store: JobStore, job: Job, label: str) -> int | str | None:
        try:
            pid = runner(slug, root, job.id)
            if pid is not None:
                store.set_pid(job.id, pid)
        except Exception:  # noqa: BLE001 - do not expose subprocess arguments or config
            store.finish(job.id, "failed", failure=f"{label} worker could not be started.")
            return f"{label} worker could not be started. Job: {job.id}"
        return pid

    @server.tool(structured_output=False)
    def snapshot_inventory() -> str:
        """Verify the saved AWS account and start an independent inventory job."""
        try:
            project = load_project(slug, base=root)
            if project.imported:
                return engine_text(
                    "transfer.imported_project", resolve_project_language(project.language)
                )
            verified = verify_project_account(factory, project)
        except ProjectAccountMismatch:
            return "Account mismatch: no AWS inventory was started."
        except Exception:  # noqa: BLE001 - never expose credential provider errors
            return "Account could not be verified; no AWS inventory was started."

        try:
            store = JobStore(project_dir(slug, base=root))
            with store.locked():
                latest = store.latest_locked()
                if latest is not None and latest.status == "running":
                    return f"A capture job is already running: {latest.id}"
                job = store.create("inventory", pid=os.getpid())
                pid = launch_locked(store, job, "Inventory")
            if isinstance(pid, str):
                return pid
            if pid is None:
                run_inventory(slug, root, job.id, session_factory=factory, verified=verified)
        except (OSError, ValueError):
            return "Inventory job state could not be updated."
        return f"Inventory job started: {job.id}"

    def start_snapshot(kind: str, label: str, prepare_target: PrepareTarget) -> str:
        try:
            project = load_project(slug, base=root)
            if project.imported:
                return engine_text(
                    "transfer.imported_project", resolve_project_language(project.language)
                )
            directory = project_dir(slug, base=root)
            store = JobStore(directory)
            with store.locked():
                latest = store.latest_locked()
                if latest is not None and latest.status == "running":
                    return f"A capture job is already running: {latest.id}"
                project = load_project(slug, base=root)
                target = prepare_target(directory, store, project)
                if isinstance(target, str):
                    return target
            try:
                verified = verify_project_account(factory, project)
                if verified[1].partition != target.partition:
                    raise ProjectAccountMismatch(target.account_id, verified[1].account_id)
            except ProjectAccountMismatch:
                return f"Account mismatch: no {label.lower()} was started."
            except Exception:  # noqa: BLE001 - never expose credential provider errors
                return f"Account could not be verified; no {label.lower()} was started."
            with store.locked():
                latest = store.latest_locked()
                if latest is not None and latest.status == "running":
                    return f"A capture job is already running: {latest.id}"
                current = prepare_target(directory, store, load_project(slug, base=root))
                if current != target:
                    return f"Capture scope changed; no {label.lower()} was started."
                job = store.create(kind, pid=os.getpid(), target=target)
                pid = launch_locked(store, job, label)
            if isinstance(pid, str):
                return pid
            if pid is None:
                run_snapshot(slug, root, job.id, session_factory=factory, verified=verified)
        except (OSError, ValueError):
            return f"{label} job state could not be updated."
        return f"{label} job started: {job.id}"

    @server.tool(structured_output=False)
    def snapshot_full() -> str:
        """Start a full snapshot of the verified account on the confirmed inventory regions."""
        return start_snapshot("full", "Full snapshot", full_target)

    @server.tool(structured_output=False)
    def snapshot_retry() -> str:
        """Retry failed collectors when retrying may help the verified account's latest snapshot."""
        return start_snapshot("retry", "Retry", retry_target)

    @server.tool(structured_output=False)
    def snapshot_status(job_id: str | None = None) -> str:
        """Read the latest capture job (or one by ID) and existing snapshot summaries."""
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
            store = JobStore(directory)
            job = store.latest() if job_id is None else store.read(job_id)
            language = resolve_project_language(project.language)
            snapshots = _existing_snapshot_lines(directory, language)
            if job is None and not snapshots:
                return "No capture job found."
            lines = _job_lines(job, project.account_id, directory, language) if job else []
            if job is not None:
                regions = ", ".join(project.regions) or engine_text("regions.none", language)
                lines.append(engine_text("capture.confirmed_regions", language, regions=regions))
            if snapshots:
                if job_id is not None and job is None:
                    lines.append(engine_text("capture.job_missing", language))
                latest = (
                    job if job_id is None or (job and job.status == "running") else store.latest()
                )
                if latest is None or latest.status != "running":
                    lines.append(engine_text("capture.idle", language))
                lines.extend(snapshots)
            safe_lines = [_safe_status_line(line, project.account_id) for line in lines]
            return _wrapped(
                "capture job status", "\n".join(safe_lines), account_id=project.account_id
            )
        except (OSError, ValueError, CredentialLeakError, PrivacyLeakError):
            return "Capture job status is unavailable."

    register_region_confirmation(server, slug, root, factory)
