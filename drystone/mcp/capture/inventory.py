"""Collect inventory through the shared CLI flow and persist only its status projection."""

import os
from datetime import UTC, datetime
from pathlib import Path

from drystone.cli import actions
from drystone.cli.project_snapshot import (
    ProjectAccountMismatch,
    build_collection_context,
    inventory_summary_lines,
    proposed_region_reasons,
    take_inventory_snapshot,
    verify_project_account,
)
from drystone.collect.aws.inventory import InventoryRegionsUnavailableError
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.mcp.capture.jobs import InventoryResult, JobStore, ProgressLog, RegionReason
from drystone.mcp.i18n import engine_text
from drystone.project.models import resolve_project_language
from drystone.project.store import load_project, project_dir


def _gap(entry: EvidenceEntry) -> str:
    # Do not persist or return AWS error messages/codes in the job projection.
    calls = ", ".join(entry.api_calls)
    return f"{entry.key} ({entry.region}): {entry.status.value}; IAM actions: {calls}"


def run_inventory(
    slug: str,
    root: Path,
    job_id: str,
    *,
    session_factory: actions.SessionFactory,
    verified: tuple | None = None,
) -> bool:
    """Run the assigned worker. A detached worker verifies its own credentials first."""
    directory = project_dir(slug, base=root)
    store = JobStore(directory)
    job = store.read(job_id)
    if job is None or job.kind != "inventory" or job.status != "running" or job.pid != os.getpid():
        return False

    result = None
    try:
        project = load_project(slug, base=root)
        if project.imported:
            raise ValueError(
                engine_text("transfer.imported_project", resolve_project_language(project.language))
            )
        session, identity = verified or verify_project_account(session_factory, project)
        if identity.account_id != project.account_id:
            raise ProjectAccountMismatch(project.account_id, identity.account_id)
        context = build_collection_context(project, session, identity, lambda: datetime.now(UTC))
        store.append_progress(
            job_id,
            (engine_text("capture.progress_scope", project.language),),
        )
        with ProgressLog(store, job_id) as out:
            inventory = take_inventory_snapshot(
                directory, context, progress=actions.make_progress_printer(out)
            )
        proposal = inventory.inventory_proposal
        if proposal is None:
            raise ValueError("inventory did not return a proposal")
        if inventory.signing.status == "failed":
            failure = "Inventory was sealed, but configured signing failed. Check signing settings."
        else:
            gaps = [
                _gap(entry)
                for entry in inventory.snapshot.entries
                if entry.status is not CollectionStatus.collected
            ]
            if proposal.incomplete_regions:
                gaps.append(f"Incomplete regions: {', '.join(proposal.incomplete_regions)}")
            if proposal.not_enabled_regions:
                gaps.append(
                    f"Not enabled in the account: {', '.join(proposal.not_enabled_regions)}"
                )
            reasons = proposed_region_reasons(project, proposal)
            result = InventoryResult(
                snapshot=inventory.name,
                account_id=project.account_id,
                signing=inventory.signing.status,
                summary=inventory_summary_lines(proposal),
                proposed_regions=tuple(reasons),
                enabled_regions=proposal.enabled_regions,
                gaps=tuple(gaps),
                region_reasons={
                    region: RegionReason(
                        resource_count=total, main_types=types, previously_confirmed=previous
                    )
                    for region, (total, types, previous) in reasons.items()
                },
            )
    except ProjectAccountMismatch:
        failure = "Account mismatch: the worker did not collect inventory."
    except InventoryRegionsUnavailableError as exc:
        failure = f"Enabled regions could not be enumerated. Gap: {_gap(exc.entry)}"
    except Exception:  # noqa: BLE001 - never persist provider/credential exceptions in the job
        failure = "Inventory collection failed. Check AWS access and project settings."

    with store.locked():
        if result is None:
            store.finish(job_id, "failed", failure=failure)
        else:
            store.finish(job_id, "awaiting_regions", result=result)
    return result is not None
