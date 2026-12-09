from datetime import timedelta

import pytest
from mcp.types import ElicitResult

from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import PointState, record_resolution, start_phase, summarize_phase
from drystone.project.store import create_project
from tests.facts.test_network_routing import IGWS, PEERS, route, table
from tests.facts.test_tables import NOW, entry
from tests.mcp.test_confirm import call_text
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.project.test_project_store import make_project

REGION = "us-east-1"


def topology(*, interfaces):
    return {
        "ec2/vpcs": [{"VpcId": "vpc-one", "IsDefault": True, "CidrBlock": "10.0.0.0/16"}],
        "ec2/subnets": [
            {"VpcId": "vpc-one", "SubnetId": "subnet-one", "AvailabilityZone": "us-east-1a"}
        ],
        "ec2/network_interfaces": interfaces,
        "ec2/route_tables": [
            table(
                "rtb-main",
                "vpc-one",
                None,
                route("0.0.0.0/0", GatewayId="igw-one"),
                route("10.1.0.0/16", VpcPeeringConnectionId="pcx-deleted"),
                route("10.2.0.0/16", state="blackhole", TransitGatewayId="tgw-one"),
            )
        ],
        IGWS: [
            {
                "InternetGatewayId": "igw-one",
                "Attachments": [{"VpcId": "vpc-one", "State": "available"}],
            }
        ],
        PEERS: [{"VpcPeeringConnectionId": "pcx-deleted", "Status": {"Code": "deleted"}}],
        "ec2/network_acls": [
            {
                "NetworkAclId": "acl-one",
                "VpcId": "vpc-one",
                "IsDefault": False,
                "Associations": [{"SubnetId": "subnet-one"}],
                "Entries": [
                    {
                        "RuleNumber": 100,
                        "Egress": False,
                        "RuleAction": "allow",
                        "Protocol": "-1",
                        "CidrBlock": "0.0.0.0/0",
                    },
                    {
                        "RuleNumber": 110,
                        "Egress": False,
                        "RuleAction": "deny",
                        "Protocol": "-1",
                        "CidrBlock": "10.1.0.0/16",
                    },
                ],
            }
        ],
    }


def prepared(tmp_path, rows, **overrides):
    project = make_project(**overrides)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, [entry(key, REGION, data) for key, data in rows.items()])
    start_phase(directory, "phase-1")
    return build_server(project.slug, base=tmp_path), directory


@pytest.mark.parametrize(
    ("language", "title", "summary", "tier", "process"),
    [
        ("en", "Network and segmentation", "Summary", "Public", "auditor statement"),
        ("es", "Red y segmentación", "Resumen", "Pública", "declaración del auditor"),
    ],
)
def test_phase_3_proposals_and_cited_pages(tmp_path, language, title, summary, tier, process):
    server, directory = prepared(
        tmp_path,
        topology(interfaces=[{"VpcId": "vpc-one", "NetworkInterfaceId": "eni-one"}]),
        language=language,
    )
    started = call_server_tool(server, "phase_start", phase_id="phase-3")
    assert title in started
    assert process in started
    log = read_logbook(directory)
    assert not log.by_type("item_reviewed") and not log.by_type("finding")
    states = log.findings().values()
    assert {state.proposal.category for state in states} == {
        "default_vpc_with_resources",
        "nacl_deny_shadowed",
        "deleted_route_target",
        "main_route_table_internet_egress",
    }
    for state in states:
        assert state.undecided and state.proposal.phase_id == "phase-3"
        assert state.proposal.citations
        assert all(
            check_citation(directory, citation).status.value == "collected"
            for citation in state.proposal.citations
        )
    for item_id, values in (
        ("3.1", ("subnet-one", tier, "us-east-1a")),
        ("3.2", ("acl-one", "100", "110")),
        ("3.7", ("rtb-main", "pcx-deleted", "tgw-one")),
    ):
        first = call_server_tool(server, "phase_facts", item_id=item_id)
        details = call_server_tool(server, "phase_facts", item_id=item_id, page=2)
        assert summary in first and "[[evidence:" in first
        assert all(value in details for value in values)
        assert "[[evidence:" in details


@pytest.mark.parametrize("regions, expected", [((REGION,), True), ((REGION, "us-west-2"), False)])
def test_not_applicable_requires_complete_confirmed_interface_coverage(tmp_path, regions, expected):
    server, directory = prepared(tmp_path, topology(interfaces=[]), regions=regions)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id=3)
    text = call_server_tool(server, "phase_facts", item_id="3.1")
    assert ("3.2–3.7" in text) is expected
    assert not read_logbook(directory).by_type("item_reviewed")


def test_phase_3_closes_reopens_and_flags_later_evidence(tmp_path):
    rows = topology(interfaces=[])
    server, directory = prepared(tmp_path, rows, language="en")
    assert "Phase started." in call_server_tool(
        server, "phase_start", phase_id="Network and segmentation"
    )
    snapshot = read_logbook(directory).by_type("snapshot_collected")[0].entry.snapshot
    record_resolution(
        directory,
        "phase-3",
        "3.1",
        basis="evidence",
        conclusion="VPC reviewed.",
        citations=[SnapshotCitation(snapshot=snapshot, key="ec2/vpcs", region=REGION)],
    )
    statement = call_server_tool(server, "phase_facts", item_id="3.12")
    assert "auditor statement or a client question" in statement and "[[evidence:" not in statement
    record_resolution(
        directory,
        "phase-3",
        "3.12",
        basis="auditor_declaration",
        conclusion="The auditor confirmed the review cadence.",
    )

    async def confirm(ctx, params):
        assert "Network and segmentation" in params.message
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    assert "phase-3 closed" in call_text(server, "phase_close", callback=confirm)
    log = read_logbook(directory)
    assert not log.by_type("finding") and all(state.undecided for state in log.findings().values())
    project = make_project(language="en")
    later = NOW + timedelta(days=1)
    changed = entry("ec2/vpcs", REGION, []).model_copy(update={"collected_at": later})
    save_full_snapshot(directory, project, [changed], started_at=later)
    summary = summarize_phase("phase-3", read_logbook(directory), directory)
    assert summary.items[0].state is PointState.revalidate
    assert "phase-3 reopened" in call_server_tool(server, "phase_reopen", phase_id="phase-3")
    assert "Phase resumed." in call_server_tool(server, "phase_start", phase_id=3)
    assert read_logbook(directory).by_type("phase_closed") == log.by_type("phase_closed")


def test_vpc_filter_applies_before_summary_and_pages(tmp_path):
    rows = topology(interfaces=[])
    rows["ec2/subnets"].extend(
        {"VpcId": "vpc-two", "SubnetId": f"subnet-other-{n:03}", "AvailabilityZone": "us-east-1b"}
        for n in range(120)
    )
    server, _ = prepared(tmp_path, rows, language="en")
    assert "Page 2 of 2" not in call_server_tool(server, "phase_facts", item_id="3.1", page=2)
    summary = call_server_tool(server, "phase_facts", item_id="3.1", vpc="vpc-one")
    assert "VPCs: 1; subnets: 1" in summary
    detail = call_server_tool(server, "phase_facts", item_id="3.1", vpc="vpc-one", page=2)
    assert "Page 2 of 2" in detail and "subnet-one" in detail and "subnet-other" not in detail
