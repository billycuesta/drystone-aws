"""The offline MCP flow proposes candidates and evaluates the auditor's selection."""

import pytest

from drystone.logbook.store import read_logbook
from drystone.privacy.gate import model_gate
from tests.facts.test_network_paths import ENIS, eni
from tests.facts.test_sensitive_segmentation import ARN, sensitive_topology
from tests.mcp.test_reading import call_server_tool
from tests.mcp.test_segmentation_phase import prepared


@pytest.mark.parametrize(
    ("language", "summary", "confirm", "unknown"),
    [
        ("en", "Summary", "Confirm or add", "unknown"),
        ("es", "Resumen", "Confirme o añada", "desconocido"),
    ],
)
def test_proposals_and_named_resources_are_localized_paged_and_cited(
    tmp_path, language, summary, confirm, unknown
):
    server, directory = prepared(tmp_path, sensitive_topology(), language=language)
    call_server_tool(server, "phase_start", phase_id="phase-3")
    first = call_server_tool(server, "phase_facts", detail=True, item_id="3.5")
    assert all(value in first for value in (summary, confirm, "ledger", "vpc-one", "[[evidence:"))
    assert "i-a" not in first
    selected = call_server_tool(
        server, "phase_facts", detail=True, item_id="3.5", resources=[ARN, "not-found"]
    )
    assert summary in selected and confirm not in selected
    details = call_server_tool(
        server, "phase_facts", detail=True, item_id="3.5", resources=[ARN, "not-found"], page=2
    )
    assert all(
        value in details for value in ("i-a", "85", "90", unknown, "not-found", "[[evidence:")
    )
    assert "eni-nat" not in details and "eni-other" not in details
    model_gate(first)
    model_gate(details)
    assert not read_logbook(directory).by_type("item_reviewed")


def test_candidates_are_paged_after_the_vpc_filter(tmp_path):
    rows = sensitive_topology()
    rows[ENIS].extend(
        eni(
            f"cache-{n:03}",
            "10.1.1.3",
            "subnet-cache",
            ["sg-cache"],
            VpcId="vpc-cache",
            RequesterId="elasticache.amazonaws.com",
        )
        for n in range(120)
    )
    server, _ = prepared(tmp_path, rows, language="en")
    first = call_server_tool(server, "phase_facts", detail=True, item_id="3.5")
    assert "Candidate sensitive resources: 121" in first
    assert "eni-cache-119" not in first
    page_two = call_server_tool(server, "phase_facts", detail=True, item_id="3.5", page=2)
    assert "eni-cache-" in page_two and "[[evidence:" in page_two
    filtered = call_server_tool(server, "phase_facts", detail=True, item_id="3.5", vpc="vpc-one")
    assert "Page 1 of 1" in filtered and "Candidate sensitive resources: 1" in filtered
    assert "eni-cache-" not in filtered
