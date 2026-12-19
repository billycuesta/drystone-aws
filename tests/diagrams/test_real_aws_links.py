"""Validate connections through MCP using synthetic EC2 describe records."""

import pytest

from drystone.mcp import diagram_tools
from drystone.privacy.account_aliases import OWN_ALIAS
from drystone.project.store import create_project
from tests.mcp.test_reading import call_tool, entry, make_project, save_full_snapshot

VPC = "vpc-00000000000000001"
SUBNET = "subnet-00000000000000001"
IGW = "igw-00000000000000001"
NAT = "nat-00000000000000001"
TABLE = "rtb-00000000000000001"
OTHER_TABLE = "rtb-00000000000000002"
DEFAULT_ROUTE = "0.0.0.0/0"
PRIVATE_ROUTE = "192.0.2.0/24"


@pytest.fixture(params=[False, True], ids=["saved-list", "describe-response"])
def aws_network(tmp_path, monkeypatch, request):
    project = make_project(active_phase="phase-3", language="en")
    directory = create_project(project, base=tmp_path)
    region = project.regions[0]
    collections = {
        "vpcs": ("Vpcs", "VpcId", [{"VpcId": VPC, "CidrBlock": "10.0.0.0/16"}]),
        "subnets": (
            "Subnets",
            "SubnetId",
            [{"SubnetId": SUBNET, "VpcId": VPC, "CidrBlock": "10.0.1.0/24"}],
        ),
        "internet_gateways": (
            "InternetGateways",
            "InternetGatewayId",
            [{"InternetGatewayId": IGW, "Attachments": [{"VpcId": VPC, "State": "available"}]}],
        ),
        "nat_gateways": (
            "NatGateways",
            "NatGatewayId",
            [{"NatGatewayId": NAT, "VpcId": VPC, "SubnetId": SUBNET, "State": "available"}],
        ),
        "route_tables": (
            "RouteTables",
            "RouteTableId",
            [
                {
                    "RouteTableId": TABLE,
                    "VpcId": VPC,
                    "Routes": [
                        {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"},
                        {
                            "DestinationCidrBlock": DEFAULT_ROUTE,
                            "GatewayId": IGW,
                            "State": "active",
                        },
                        {
                            "DestinationCidrBlock": PRIVATE_ROUTE,
                            "NatGatewayId": NAT,
                            "State": "active",
                        },
                    ],
                    "Associations": [
                        {
                            "RouteTableAssociationId": "rtbassoc-00000000000000001",
                            "RouteTableId": TABLE,
                            "SubnetId": SUBNET,
                            "Main": False,
                            "AssociationState": {"State": "associated"},
                        }
                    ],
                },
                {
                    "RouteTableId": OTHER_TABLE,
                    "VpcId": VPC,
                    "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}],
                    "Associations": [{"RouteTableId": OTHER_TABLE, "Main": True}],
                },
            ],
        ),
    }
    entries = [
        entry(f"ec2/{resource}", region, {member: rows} if request.param else rows)
        for resource, (member, _, rows) in collections.items()
    ]
    snapshot = save_full_snapshot(directory, project, entries)
    aliased = snapshot.replace(project.account_id, OWN_ALIAS)
    refs = {resource: f"[[evidence:{aliased}/ec2/{resource}@{region}]]" for resource in collections}
    components = []
    ids = {}
    for resource, (_, identity, rows) in collections.items():
        for row in rows:
            index = len(components)
            label = row[identity]
            ids[label] = f"node-{index}"
            components.append(
                {
                    "id": ids[label],
                    "type": "cloud",
                    "label": label,
                    "pos": [80 + 300 * index, 100],
                    "citations": [refs[resource]],
                }
            )
    rendered = []

    def render(diagram_type, candidate, staging):
        rendered.append(candidate)
        return b"<!doctype html><title>Synthetic network</title>"

    monkeypatch.setattr(diagram_tools, "render_archify", render)

    def draw(links):
        candidate = {
            "schema_version": 1,
            "diagram_type": "architecture",
            "meta": {"title": "Synthetic network", "quality_profile": "standard"},
            "components": components,
            "connections": links,
        }
        return call_tool(
            tmp_path,
            project.slug,
            "diagram_create",
            diagram_type="architecture",
            candidate=candidate,
        )

    return directory, draw, ids, refs, rendered


@pytest.mark.parametrize("reverse", [False, True], ids=["references", "reverse"])
def test_ec2_records_support_connections(aws_network, reverse):
    directory, draw, ids, refs, rendered = aws_network
    links = []
    for owner, peer, evidence, label in (
        (IGW, VPC, "internet_gateways", "available"),
        (SUBNET, VPC, "subnets", None),
        (NAT, SUBNET, "nat_gateways", "available"),
        (TABLE, IGW, "route_tables", DEFAULT_ROUTE),
        (TABLE, NAT, "route_tables", PRIVATE_ROUTE),
        (TABLE, SUBNET, "route_tables", "associated"),
    ):
        start, end = (peer, owner) if reverse else (owner, peer)
        link = {"from": ids[start], "to": ids[end], "citations": [refs[evidence]]}
        if label:
            link["label"] = label
        links.append(link)
    result = draw(links)
    assert result.startswith("Diagram created:"), result
    (html,) = (directory / "diagrams").glob("*.html")
    assert result == f"Diagram created: diagrams/{html.name}"
    (prepared,) = rendered
    assert [(link["from"], link["to"]) for link in prepared["connections"]] == [
        (link["from"], link["to"]) for link in links
    ]


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("different-records", "citation 1: element is not shown"),
        ("different-route", "citation 1: element is not shown"),
        ("invented-label", "citation 1: element is not shown"),
        ("wrong-endpoint-cited", "citation 1: element is not shown"),
        ("uncited", "missing snapshot citation"),
        ("unavailable", "citation 1: evidence is missing"),
    ],
)
def test_ec2_connection_refusals(aws_network, case, reason):
    directory, draw, ids, refs, rendered = aws_network
    link = {"from": ids[TABLE], "to": ids[IGW], "citations": [refs["route_tables"]]}
    if case == "different-records":
        link["from"] = ids[OTHER_TABLE]
    elif case == "different-route":
        link["label"] = PRIVATE_ROUTE
    elif case == "invented-label":
        link["label"] = "Imaginary path"
    elif case == "wrong-endpoint-cited":
        link["citations"] = [refs["internet_gateways"]]
    elif case == "uncited":
        del link["citations"]
    elif case == "unavailable":
        link["citations"] = ["[[evidence:unknown/ec2/route_tables@eu-west-1]]"]
    assert f"connections[0]: {reason}" in draw([link])
    assert rendered == []
    assert not (directory / "diagrams").exists()
