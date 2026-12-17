"""Counts the assistant takes from the saved phase and snapshot status are not foreign numbers."""

import re

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.context import current_snapshot_citations
from drystone.mcp.server import build_server
from drystone.phases.progress import summarize_phase
from drystone.project.snapshots import current_snapshot
from drystone.project.store import project_dir
from drystone.report import item_data_blocks
from tests.facts.test_tables import entry
from tests.mcp.test_reading import call_server_tool
from tests.mcp.test_report_tools import with_summary
from tests.report.test_report_data import role, saved_project

GAP_REGIONS = (
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "ap-south-1",
    "ap-northeast-1",
    "sa-east-1",
    "ca-central-1",
)
GAPS = len(GAP_REGIONS)  # access-denied entries; no item page of the scope shows this figure


def create(root, slug, **arguments):
    arguments = with_summary(root, slug, arguments)
    return call_server_tool(build_server(slug, base=root), "report_create", **arguments)


def cited(root, slug, text):
    token = sorted(current_snapshot_citations(project_dir(slug, base=root)))[0]
    return {"item": "5.3", "text": text, "citations": [token]}


def project_with_gaps(tmp_path):
    denied = CollectionStatus.access_denied
    extra = [entry("iam/identity_providers", region, None, denied) for region in GAP_REGIONS]
    return saved_project(tmp_path, [role("operator", "s3:Get*")], extra=extra)


def saved_status(root, slug):
    directory = project_dir(slug, base=root)
    summary = summarize_phase("phase-5", read_logbook(directory), directory)
    snapshot = current_snapshot(directory)
    gaps = sum(entry.status is not CollectionStatus.collected for entry, _ in snapshot.values())
    return summary.resolved_required, summary.total_required, gaps


def test_phase_status_and_snapshot_gap_counts_do_not_warn(tmp_path):
    slug = project_with_gaps(tmp_path)
    resolved, total, gaps = saved_status(tmp_path, slug)
    assert gaps == GAPS  # the synthetic gaps are in the current snapshot
    data = asyncio_items(tmp_path, slug)
    assert str(gaps) not in re.findall(r"\d+", data) and str(total) not in re.findall(r"\d+", data)
    text = f"Phase 5 has {resolved} of {total} required items resolved; {gaps} gaps remain."
    out = create(
        tmp_path, slug, title="Status", items=["5.3"], comments=[cited(tmp_path, slug, text)]
    )
    assert "not found" not in out


def test_invented_number_still_warns_beside_status_counts(tmp_path):
    slug = project_with_gaps(tmp_path)
    resolved, total, _ = saved_status(tmp_path, slug)
    text = f"{resolved} of {total} required items resolved; 987654 roles."
    out = create(
        tmp_path, slug, title="Status", items=["5.3"], comments=[cited(tmp_path, slug, text)]
    )
    assert "987654" in out
    assert "saved status" in out or "estado guardado" in out


def asyncio_items(tmp_path, slug):
    import asyncio

    data = asyncio.run(item_data_blocks(slug, tmp_path, items=["5.3"]))
    return " ".join(getattr(block, "text", "") for block in data)
