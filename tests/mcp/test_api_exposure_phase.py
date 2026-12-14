import pytest

from drystone.logbook.citations import check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_api_exposure import REST, V2, sources
from tests.facts.test_public_storage import REGION, saved
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    ("language", "summary", "restricted", "preflight", "count"),
    [
        ("en", "Summary", "restricted by resource policy", "CORS preflight", "CORS preflights: 1"),
        (
            "es",
            "Resumen",
            "restringido por la política de recursos",
            "verificación previa de CORS",
            "verificaciones previas de CORS: 1",
        ),
    ],
)
def test_api_phase_pages_filters_and_proposes_without_accepting(
    tmp_path, language, summary, restricted, preflight, count
):
    project = make_project(regions=(REGION, "us-west-2"), language=language)
    directory = create_project(project, base=tmp_path)
    data = sources()
    methods = data[REST, REGION][0]["Resources"][0]["resourceMethods"]
    methods.append({**methods[0], "httpMethod": "OPTIONS", "methodIntegration": {"type": "MOCK"}})
    v2 = data[V2, REGION][-1]
    v2["Routes"] = [
        *v2["Routes"],
        *({"RouteKey": f"GET /disabled-{i:03}", "AuthorizationType": "NONE"} for i in range(60)),
    ]
    save_full_snapshot(directory, project, [entry for entry, _ in saved(data).values()])
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=2)
    (state,) = read_logbook(directory).findings().values()
    proposal = state.proposal
    assert state.undecided and proposal.item_id == "2.7" and proposal.severity == "medium"
    assert proposal.category == "unauthenticated_api_or_function_url"
    assert all(term in proposal.description for term in ("rest-open", "ws-open", "fn-open"))
    assert not any(
        term in proposal.description
        for term in ("rest-private", "rest-unknown", "rest-source", "http-disabled", "api-gql")
    )
    assert "rest-open/items [OPTIONS]" not in proposal.description
    assert len(proposal.citations) == 3
    assert all(check_citation(directory, c).status.value == "collected" for c in proposal.citations)
    first = call_server_tool(server, "phase_facts", item_id="2.7", region=REGION)
    assert all(
        term in first
        for term in (summary, restricted, "rest-unknown", "API_KEY", "fn-open", f"/{REST}@{REGION}")
    )
    assert count in first
    assert (
        "API keys are treated as authentication"
        if language == "en"
        else "Las claves de API se consideran autenticación"
    ) in first
    assert any(
        "rest-open/items [OPTIONS]" in line and preflight in line and "MOCK" in line
        for line in first.splitlines()
    )
    second = call_server_tool(server, "phase_facts", item_id="2.7", region=REGION, page=2)
    assert "http-disabled/disabled-" in second and "fn-open" not in second
    west = call_server_tool(server, "phase_facts", item_id="2.7", region="us-west-2")
    assert "rest-open" not in west and "fn-open" not in west
    assert ("not determined" if language == "en" else "No se determina") in west
    entry_points = call_server_tool(server, "phase_facts", item_id="2.1", region=REGION)
    assert all(term in entry_points for term in ("rest-private", "graphql", "fn-iam", "ws-open"))
