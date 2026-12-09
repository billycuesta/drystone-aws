import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_egress_dns import dns_fixture, egress_fixture
from tests.facts.test_network_paths import REGION
from tests.mcp.test_reading import call_server_tool
from tests.mcp.test_segmentation_phase import entry, make_project, save_full_snapshot


@pytest.mark.parametrize(
    ("language", "summary", "candidate", "reachability"),
    [
        ("en", "Summary", "Candidate for review", "Reachable"),
        ("es", "Resumen", "Candidato a revisión", "Alcanzable"),
    ],
)
def test_egress_and_dns_phase_pages(tmp_path, language, summary, candidate, reachability):
    project = make_project(language=language, regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    saved = egress_fixture("nat_gateway") | dns_fixture()
    save_full_snapshot(
        directory, project, [entry(key, region, rows) for (key, region), rows in saved.items()]
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=2)
    egress = call_server_tool(server, "phase_facts", item_id="2.13", region=REGION)
    assert all(
        value in egress
        for value in (
            summary,
            "i-b",
            reachability,
            "nat-one",
            "80–90",
            "vpce-files",
            "/ec2/route_tables@",
        )
    )
    dns = "\n".join(
        call_server_tool(server, "phase_facts", item_id="2.14", region="global", page=p)
        for p in (1, 2)
    )
    assert all(
        value in dns
        for value in (
            summary,
            "missing.example.test",
            candidate,
            "/route53/hosted_zones@global",
            "/elbv2/load_balancers@",
        )
    )
    assert "missing.example.test" not in call_server_tool(
        server, "phase_facts", item_id="2.14", region=REGION
    )
    assert not read_logbook(directory).findings()
