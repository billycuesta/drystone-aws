from datetime import timedelta

import pytest
from mcp.types import ElicitResult

from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import read_logbook
from drystone.phases.progress import PointState, record_resolution, summarize_phase
from tests.facts.test_exposure import exposure_fixture, nat_and_compute_entry_points
from tests.facts.test_network_paths import ENIS, GROUPS, ROUTES, group
from tests.facts.test_tables import NOW, entry
from tests.mcp.test_confirm import call_text
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.mcp.test_segmentation_phase import REGION, prepared
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    ("language", "title", "summary", "effective", "apparent"),
    [
        ("en", "Internet exposure", "Summary", "Effective exposure", "Apparent exposure"),
        ("es", "Exposición a internet", "Resumen", "Exposición efectiva", "Exposición aparente"),
    ],
)
def test_phase_2_lists_cited_exposure_and_proposes_findings(
    tmp_path, language, title, summary, effective, apparent
):
    rows = exposure_fixture(ipv6=True)
    rows[GROUPS].append(group("sgr-db", "sg-a", False, 5432, 5432, CidrIpv6="::/0"))
    server, directory = prepared(tmp_path, rows, language=language)
    started = call_server_tool(server, "phase_start", phase_id=title)
    assert title in started and "2.14" in started and "Global Accelerator" in started
    log = read_logbook(directory)
    findings = {state.proposal.category: state for state in log.findings().values()}
    assert set(findings) == {"admin_port_effective_exposure", "data_port_effective_exposure"}
    for state in findings.values():
        proposal = state.proposal
        assert state.undecided and proposal.phase_id == "phase-2" and proposal.item_id == "2.5"
        assert proposal.severity == "high" and "i-a" in proposal.description and proposal.citations
        assert all(
            check_citation(directory, citation).status.value == "collected"
            for citation in proposal.citations
        )
    assert not log.by_type("finding") and not log.by_type("item_reviewed")
    for item in ("2.1", "2.2", "2.3", "2.4", "2.5"):
        first = call_server_tool(server, "phase_facts", item_id=item, region=REGION)
        assert summary in first and "[[evidence:" in first
    ports = call_server_tool(server, "phase_facts", item_id="2.5")
    assert effective in ports and "22" in ports and "5432" in ports and "i-a" in ports
    assert "i-a" not in call_server_tool(server, "phase_facts", item_id="2.5", region="us-west-2")
    opened = call_server_tool(server, "phase_facts", item_id="2.2")
    assert "sg-unused" in opened and "::/0" in opened
    rows[ROUTES][0]["Routes"] = []
    project = make_project(language=language)
    later = NOW + timedelta(days=1)
    save_full_snapshot(
        directory,
        project,
        [
            entry(key, REGION, data).model_copy(update={"collected_at": later})
            for key, data in rows.items()
        ],
        started_at=later,
    )
    assert apparent in call_server_tool(server, "phase_facts", item_id="2.4")


@pytest.mark.parametrize(
    ("has_instance", "complete", "expected"),
    [(False, True, True), (True, True, False), (False, False, False)],
)
def test_phase_2_only_proposes_not_applicable_for_confirmed_absence(
    tmp_path, has_instance, complete, expected
):
    rows = exposure_fixture()
    rows[ENIS] = []
    if not has_instance:
        rows["inventory/ec2_instances"] = {"count": 0, "resources": []}
    regions = (REGION,) if complete else (REGION, "us-west-2")
    server, directory = prepared(tmp_path, rows, regions=regions, language="en")
    call_server_tool(server, "phase_start", phase_id=2)
    text = call_server_tool(server, "phase_facts", item_id="2.5")
    assert ("Proposed not applicable" in text) is expected
    assert not read_logbook(directory).by_type("item_reviewed")


@pytest.mark.parametrize(
    ("language", "compute", "edge"), [("en", "compute", "edge"), ("es", "cómputo", "perímetro")]
)
def test_nat_entry_point_is_rendered_after_compute_on_page_one(tmp_path, language, compute, edge):
    server, _ = prepared(tmp_path, nat_and_compute_entry_points(), language=language)
    call_server_tool(server, "phase_start", phase_id=2)
    for item in ("2.1", "2.4", "2.5"):
        first = call_server_tool(server, "phase_facts", item_id=item, region=REGION)
        assert first.index(f"i-a ({compute}, {REGION})") < first.index(
            f"eni-nat ({edge}, {REGION})"
        )
        assert f"/{ENIS}@{REGION}]]" in first


def test_apparent_exposure_does_not_propose_a_finding(tmp_path):
    server, directory = prepared(tmp_path, exposure_fixture(routed=False), language="en")
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id=2)
    ports = call_server_tool(server, "phase_facts", item_id="2.5")
    assert "Apparent exposure" in ports and "i-a" in ports
    assert not read_logbook(directory).findings()


def test_phase_2_closes_reopens_and_flags_later_evidence(tmp_path):
    project = make_project(language="en")
    rows = exposure_fixture()
    server, directory = prepared(tmp_path, rows, language="en")
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id=2)
    snapshot = read_logbook(directory).by_type("snapshot_collected")[0].entry.snapshot
    record_resolution(
        directory,
        "phase-2",
        "2.1",
        basis="evidence",
        conclusion="Entry points reviewed.",
        citations=[SnapshotCitation(snapshot=snapshot, key=ENIS, region=REGION)],
    )

    async def confirm(ctx, params):
        assert "Internet exposure" in params.message
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    assert "phase-2 closed" in call_text(server, "phase_close", callback=confirm)
    later = NOW + timedelta(days=1)
    changed = entry(ENIS, REGION, []).model_copy(update={"collected_at": later})
    save_full_snapshot(directory, project, [changed], started_at=later)
    assert (
        summarize_phase("phase-2", read_logbook(directory), directory).items[0].state
        is PointState.revalidate
    )
    assert "phase-2 reopened" in call_server_tool(server, "phase_reopen", phase_id=2)
    assert "Phase resumed." in call_server_tool(server, "phase_start", phase_id=2)
