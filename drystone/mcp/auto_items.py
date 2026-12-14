"""Resolve catalog items answered by evidence already collected by Drystone."""

from contextlib import suppress
from pathlib import Path

from drystone.core.evidence import CollectionStatus, load_snapshot
from drystone.logbook.citations import MANIFEST_KEY, SnapshotCitation
from drystone.logbook.models import SnapshotCollected
from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from drystone.mcp.scribe.storage import open_store
from drystone.phases.progress import (
    PhaseStatus,
    PointState,
    phase_status,
    record_resolution,
    summarize_phase,
)
from drystone.project.models import ProjectLanguage, resolve_project_language
from drystone.project.store import load_project

_PHASE = "phase-1"
_ITEM = "1.1"
_KEY = "iam/account_summary"


def proposed_port_applicability(fact: dict, language: ProjectLanguage):
    """Present the phase 2 proposal without writing an item resolution."""
    if proposal := fact["not_applicable"]:
        return engine_text("exposure.not_applicable", language), proposal["evidence_keys"]
    return None


def proposed_managed_applicability(fact: dict, language: ProjectLanguage):
    """Present a cited absence proposal without writing an item resolution."""
    if proposal := fact["not_applicable"]:
        return engine_text("exposure.managed.not_applicable", language), proposal["evidence_keys"]
    return None


def proposed_certificate_applicability(fact: dict, language: ProjectLanguage):
    """Present a cited ACM absence proposal without writing an item resolution."""
    if proposal := fact["not_applicable"]:
        return engine_text("exposure.acm.not_applicable", language), proposal["evidence_keys"]
    return None


def try_address_identity(project_dir: Path) -> None:
    """Backfill identity without making server startup or phase status depend on the write."""
    with suppress(Exception):
        address_identity(project_dir)


def address_identity(project_dir: Path) -> None:
    """Record the identity verified by STS when collecting the latest full snapshot."""
    # The server and detached snapshot worker can run this rule concurrently.
    with open_store(project_dir, "auto_items.lock", write=True, lock_timeout=None):
        view = read_logbook(project_dir)
        if phase_status(_PHASE, view) is not PhaseStatus.in_progress:
            return
        latest = next(
            (
                e
                for e in reversed(view.entries)
                if isinstance(e, SnapshotCollected) and e.kind == "full"
            ),
            None,
        )
        if latest is None:
            return
        summary = summarize_phase(_PHASE, view, project_dir)
        if not any(
            item.item_id == _ITEM and item.state is PointState.pending for item in summary.items
        ):
            return

        project = load_project(project_dir.name, base=project_dir.parent)
        full = load_snapshot(project_dir / "snapshots" / latest.snapshot)
        arn = full.manifest.collected_by
        if full.manifest.account_id != project.account_id or not arn:
            return
        fields = arn.split(":", 5)
        if (
            len(fields) != 6
            or fields[:2] != ["arn", project.partition]
            or fields[4] != project.account_id
        ):
            return
        if not any(
            e.key == _KEY and e.region == "global" and e.status is CollectionStatus.collected
            for e in full.entries
        ):
            return
        citation = SnapshotCitation(snapshot=latest.snapshot, key=MANIFEST_KEY, region="global")
        conclusion = engine_text(
            "logbook.audit_identity",
            resolve_project_language(project.language),
            arn=arn,
            account=project.account_id,
        )
        record_resolution(
            project_dir,
            _PHASE,
            _ITEM,
            "reviewed",
            conclusion=conclusion,
            citations=[citation.model_dump()],
            origin="agent_proposed",
        )
