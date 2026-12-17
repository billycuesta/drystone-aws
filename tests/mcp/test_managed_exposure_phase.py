import pytest

from drystone.logbook.citations import check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_managed_exposure import (
    ANALYZERS,
    CLUSTERS,
    EKS,
    FINDINGS,
    RDS,
    REGION,
    ambiguous_sources,
    managed_sources,
    policy_sources,
    private_subnet_sources,
)
from tests.facts.test_network_paths import ENIS
from tests.facts.test_public_storage import saved
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.project.test_project_store import make_project


def start(tmp_path, language, rows, regions):
    project = make_project(regions=regions, language=language)
    directory = create_project(project, base=tmp_path)
    data = {
        (key, region): value for region, sources in rows.items() for key, value in sources.items()
    }
    save_full_snapshot(directory, project, [entry for entry, _ in saved(data).values()])
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=2)
    return directory, server


@pytest.mark.parametrize(
    ("language", "summary", "limitation"),
    [("en", "Summary", "Declared limitation"), ("es", "Resumen", "Limitación declarada")],
)
def test_managed_phase_pages_cites_and_proposes(tmp_path, language, summary, limitation):
    west = "us-west-2"
    sources = {**managed_sources(), **policy_sources()}
    template = sources[FINDINGS][-2]
    sources[FINDINGS].extend(
        {**template, "id": f"{i:03}", "resource": f"arn:aws:s3:::example-more-{i:03}"}
        for i in range(65)
    )
    directory, server = start(
        tmp_path, language, {REGION: sources, west: {ANALYZERS: []}}, (REGION, west)
    )
    proposals = [
        state
        for state in read_logbook(directory).findings().values()
        if state.proposal.item_id == "2.8"
    ]
    assert {state.proposal.category: state.proposal.severity for state in proposals} == {
        "managed_database_effective_exposure": "high",
        "eks_endpoint_open_to_internet": "medium",
    }
    for state in proposals:
        proposal = state.proposal
        assert state.undecided and proposal.item_id == "2.8" and proposal.citations
        assert all(
            check_citation(directory, c).status.value == "collected" for c in proposal.citations
        )
    managed = call_server_tool(server, "phase_facts", item_id="2.8", region=REGION, detail=True)
    assert all(
        term in managed
        for term in (summary, "ledger", "5432", "open-kube", "0.0.0.0/0", f"/{RDS}@{REGION}")
    )
    assert "private-kube" not in managed
    first = call_server_tool(server, "phase_facts", item_id="2.9", region=REGION, detail=True)
    assert all(term in first for term in (summary, "example-active", f"/{FINDINGS}@{REGION}"))
    second = call_server_tool(
        server, "phase_facts", item_id="2.9", region=REGION, page=2, detail=True
    )
    assert "example-more-" in second and "example-active" not in second
    west_page = call_server_tool(server, "phase_facts", item_id="2.9", region=west)
    assert limitation in west_page and "example-active" not in west_page
    assert ("not determined" if language == "en" else "No se determinan") in west_page


def test_public_database_blocked_by_route_and_analyzer_without_findings(tmp_path):
    sources = {**managed_sources(routed=False), ANALYZERS: policy_sources()[ANALYZERS]}
    directory, server = start(tmp_path, "en", {REGION: sources}, (REGION,))
    assert {state.proposal.category for state in read_logbook(directory).findings().values()} == {
        "eks_endpoint_open_to_internet"
    }
    managed = call_server_tool(server, "phase_facts", item_id="2.8")
    assert "Apparent exposure" in managed and "no matching route" in managed
    policy = call_server_tool(server, "phase_facts", item_id="2.9")
    assert "findings are not available in saved evidence" in policy
    assert f"/{ANALYZERS}@{REGION}" in policy


@pytest.mark.parametrize(
    ("language", "attribution", "basis"),
    [
        ("en", "Inferred attribution", "DB subnet group"),
        ("es", "Atribución inferida", "grupo de subredes de BD"),
    ],
)
def test_unique_rds_inference_is_cited_and_proposed(tmp_path, language, attribution, basis):
    sources = managed_sources(requester="amazon-rds")
    directory, server = start(tmp_path, language, {REGION: sources}, (REGION,))
    (state,) = database_proposals(directory)
    assert state.undecided and state.proposal.severity == "high"
    output = call_server_tool(server, "phase_facts", item_id="2.8")
    for rendered in (output, state.proposal.description):
        assert all(term in rendered for term in (attribution, basis, "vpc-one", "subnet-a", "sg-a"))
    assert {RDS, ENIS} <= {citation.key for citation in state.proposal.citations}


def database_proposals(directory):
    return [
        state
        for state in read_logbook(directory).findings().values()
        if state.proposal.category == "managed_database_effective_exposure"
    ]


def test_ambiguous_rds_inference_names_other_candidates_in_finding(tmp_path):
    directory, server = start(tmp_path, "en", {REGION: ambiguous_sources()}, (REGION,))
    (state,) = database_proposals(directory)
    assert state.undecided
    output = call_server_tool(server, "phase_facts", item_id="2.8", detail=True)
    for rendered in (output, state.proposal.description):
        assert rendered.count("Ambiguous inferred attribution") == 2
        assert "Other candidates: private-sibling, sibling" in rendered
        assert "Other candidates: ledger, private-sibling" in rendered


@pytest.mark.parametrize("private_subnet", [False, True])
def test_unmatched_and_private_subnet_rds_stay_apparent(tmp_path, private_subnet):
    if private_subnet:
        sources = private_subnet_sources()
    else:
        sources = managed_sources(requester="amazon-rds")
        sources[ENIS][0]["SubnetId"] = "subnet-other"
    directory, server = start(tmp_path, "en", {REGION: sources}, (REGION,))
    assert not database_proposals(directory)
    output = call_server_tool(server, "phase_facts", item_id="2.8")
    assert "Apparent exposure" in output
    if private_subnet:
        assert "Inferred attribution" in output and "unreachable" in output
    else:
        assert "no attributable interface" in output


def test_not_applicable_is_a_cited_proposal_not_a_resolution(tmp_path):
    directory, server = start(
        tmp_path,
        "en",
        {REGION: {RDS: [], EKS: [], CLUSTERS: {"count": 0, "resources": []}}},
        (REGION,),
    )
    before = read_logbook(directory).entries
    text = call_server_tool(server, "phase_facts", item_id="2.8")
    assert "Proposed not applicable for 2.8" in text and f"/{EKS}@{REGION}" in text
    assert before == read_logbook(directory).entries
