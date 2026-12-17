import pytest

from drystone.logbook.citations import check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_public_storage import BUCKETS, EBS, ECR, GRANT, REGION, bucket_sources, saved
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    ("language", "summary", "website", "preventive"),
    [
        ("en", "Summary", "Website hosting", "BlockPublicPolicy (preventive only)"),
        ("es", "Resumen", "Alojamiento web", "BlockPublicPolicy (solo preventivo)"),
    ],
)
def test_storage_phase_pages_and_proposes_only_cited_public_resources(
    tmp_path, language, summary, website, preventive
):
    project = make_project(regions=(REGION, "us-west-2"), language=language)
    directory = create_project(project, base=tmp_path)
    sources = bucket_sources(
        account=("BlockPublicPolicy",), grant={**GRANT, "Action": "s3:GetObject"}
    )
    sources[EBS, REGION] = [
        {"SnapshotId": "snap-public", "Shares": ["all"]},
        {"SnapshotId": "snap-private", "Shares": ["210987654321"]},
    ]
    sources[ECR, REGION] = [
        {
            "RepositoryName": "repository-public",
            "Status": "collected",
            "Document": {"Statement": GRANT},
        }
    ]
    buckets = sources[BUCKETS, "global"]
    buckets.extend({**buckets[0], "Name": f"unknown-{idx:03}"} for idx in range(50))
    save_full_snapshot(directory, project, [entry for entry, _ in saved(sources).values()])
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=2)
    states = read_logbook(directory).findings().values()
    assert {state.proposal.category for state in states} == {
        "public_snapshot_or_image",
        "public_s3_bucket",
    }
    for state in states:
        proposal = state.proposal
        assert state.undecided and proposal.item_id == "2.6" and proposal.severity == "high"
        if proposal.category == "public_s3_bucket":
            assert "test-bucket" in proposal.description
        assert proposal.citations and all(
            check_citation(directory, c).status.value == "collected" for c in proposal.citations
        )
        assert not any(
            name in proposal.description
            for name in ("snap-private", "unknown-000", "repository-public")
        )
    first = call_server_tool(server, "phase_facts", item_id="2.6", region=REGION, detail=True)
    assert all(
        term in first
        for term in (
            summary,
            "snap-public",
            "repository-public",
            "test-bucket",
            preventive,
            "/s3/account_public_access_block@global",
        )
    )
    second = call_server_tool(
        server, "phase_facts", item_id="2.6", region=REGION, page=2, detail=True
    )
    assert "unknown-" in second and "snap-public" not in second
    pages = first + second
    assert (
        website in pages
        and ("cuenta externa A" if language == "es" else "external account A") in pages
    )
    west = call_server_tool(server, "phase_facts", item_id="2.6", region="us-west-2")
    assert "test-bucket" not in west and "snap-public" not in west
