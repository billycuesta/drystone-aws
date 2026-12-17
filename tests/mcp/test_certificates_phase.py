from datetime import timedelta

import pytest

from drystone.logbook.citations import check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_certificates import CLOUDFRONT_REGION, EAST, KEY, REGION, arn, cert
from tests.facts.test_edge_protection import DOMAINS
from tests.facts.test_tables import NOW
from tests.mcp.test_reading import call_server_tool
from tests.mcp.test_segmentation_phase import entry, make_project, save_full_snapshot


def prepared(tmp_path, language, regional, east, *, extra=()):
    project = make_project(language=language, regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    entries = [entry(KEY, REGION, regional), *extra]
    if east is not None:
        entries.append(entry(CLOUDFRONT_REGION, "global", east))
    save_full_snapshot(directory, project, entries)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=2)
    return server, directory


@pytest.mark.parametrize(
    ("language", "summary", "weak", "absence", "orphaned"),
    [
        ("en", "Summary", "RSA below 2048", "Proposed not applicable for 2.12", "Orphaned"),
        (
            "es",
            "Resumen",
            "RSA por debajo de 2048",
            "Se propone no aplicable para 2.12",
            "Huérfano",
        ),
    ],
)
def test_certificate_phase_proposals_pages_and_scope(
    tmp_path, language, summary, weak, absence, orphaned
):
    old = cert("old", expiry="2000-01-01T00:00:00Z")
    due_date = (NOW + timedelta(days=10)).isoformat()
    due = cert("imported", region=EAST, expiry=due_date)
    aws = cert("managed", region=EAST, expiry=due_date, Type="AMAZON_ISSUED")
    custom_domain = entry(
        DOMAINS, REGION, [{"domainName": "rest.example.test", "certificateArn": arn(aws)}]
    )
    server, directory = prepared(
        tmp_path / "configured", language, [old], [due, aws], extra=(custom_domain,)
    )
    states = {s.proposal.category: s for s in read_logbook(directory).findings().values()}
    for category, severity, row in (
        ("expired_certificate", "medium", old),
        ("imported_certificate_expiring", "low", due),
    ):
        state = states[category]
        assert state.undecided and state.proposal.severity == severity
        assert arn(row) in state.proposal.description
        assert state.proposal.citations and all(
            check_citation(directory, citation).status.value == "collected"
            for citation in state.proposal.citations
        )
    assert set(states) == {"expired_certificate", "imported_certificate_expiring"}
    args = {"item_id": "2.12", "region": EAST}
    first = call_server_tool(server, "phase_facts", detail=True, **args)
    text = first + "\n".join(
        call_server_tool(server, "phase_facts", detail=True, **args, page=p) for p in (2, 3)
    )
    assert summary in first
    assert all(
        x in text
        for x in (
            "imported.example.test",
            "managed.example.test",
            weak,
            orphaned,
            "rest.example.test",
            "API Gateway REST",
            f"/{DOMAINS}@{REGION}",
            f"/{CLOUDFRONT_REGION}@global",
        )
    )
    assert "old.example.test" not in text

    empty, empty_dir = prepared(tmp_path / "empty", language, [], [])
    output = call_server_tool(empty, "phase_facts", detail=True, item_id="2.12")
    assert absence in output and f"/{CLOUDFRONT_REGION}@global" in output
    assert absence not in call_server_tool(empty, "phase_facts", detail=True, **args)
    assert not read_logbook(empty_dir).by_type("item_reviewed")

    missing, _ = prepared(tmp_path / "missing", language, [], None)
    assert absence not in call_server_tool(missing, "phase_facts", detail=True, item_id="2.12")
