"""Independent subnet route classification model."""

from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from drystone.core.evidence import EvidenceEntry
from drystone.facts.network import build_network_map

NOW = datetime(2025, 1, 1, tzinfo=UTC)


def entry(key, records):
    return EvidenceEntry(
        key=f"ec2/{key}",
        region="us-east-1",
        status="collected",
        data=records,
        api_calls=("ec2:DescribeVpcs",),
        collected_at=NOW,
    )


@given(
    st.lists(
        st.tuples(
            st.booleans(),
            st.sampled_from(["igw", "nat", "eigw", "none", "other"]),
            st.booleans(),
            st.booleans(),
        ),
        min_size=1,
        max_size=8,
    )
)
def test_subnet_classification_matches_independent_route_model_and_is_repeatable(cases):
    tables = [
        {"RouteTableId": "main", "VpcId": "vpc-a", "Associations": [{"Main": True}], "Routes": []}
    ]
    subnets = []
    expected = {}
    effective_tables = {}
    for index, (explicit, target, ipv6, blackhole) in enumerate(cases):
        subnet_id = f"subnet-{index}"
        subnets.append({"VpcId": "vpc-a", "SubnetId": subnet_id})
        if explicit:
            table = {
                "RouteTableId": f"table-{index}",
                "VpcId": "vpc-a",
                "Associations": [{"SubnetId": subnet_id}],
                "Routes": [],
            }
            tables.append(table)
        else:
            table = tables[0]
        if target != "none":
            route = {
                "DestinationIpv6CidrBlock" if ipv6 else "DestinationCidrBlock": "::/0"
                if ipv6
                else "0.0.0.0/0"
            }
            route.update(
                {
                    "igw": {"GatewayId": "igw-a"},
                    "nat": {"NatGatewayId": "nat-a"},
                    "eigw": {"EgressOnlyInternetGatewayId": "eigw-a"},
                    "other": {"TransitGatewayId": "tgw-a"},
                }[target]
            )
            if blackhole:
                route["State"] = "blackhole"
            else:
                route["State"] = "active"
            table["Routes"].append(route)
        effective_tables[subnet_id] = table
    for subnet_id, table in effective_tables.items():
        # Use the effective table's routes independently of the implementation.
        effective = [route for route in table["Routes"] if route.get("State") != "blackhole"]
        if any(route.get("GatewayId") == "igw-a" for route in effective):
            result = "public"
        elif any(
            route.get("NatGatewayId") == "nat-a"
            or route.get("EgressOnlyInternetGatewayId") == "eigw-a"
            for route in effective
        ):
            result = "private_with_egress"
        elif effective:
            result = "default_route_other"
        else:
            result = "isolated"
        expected[subnet_id] = result
    entries = [
        entry("vpcs", [{"VpcId": "vpc-a"}]),
        entry("subnets", subnets),
        entry("route_tables", tables),
        entry(
            "internet_gateways",
            [{"InternetGatewayId": "igw-a", "Attachments": [{"VpcId": "vpc-a"}]}],
        ),
        entry("nat_gateways", [{"NatGatewayId": "nat-a", "VpcId": "vpc-a", "State": "available"}]),
        entry(
            "egress_only_internet_gateways",
            [{"EgressOnlyInternetGatewayId": "eigw-a", "Attachments": [{"VpcId": "vpc-a"}]}],
        ),
    ]
    output = build_network_map(entries)
    actual = {
        row["subnet_id"]: row["classification"]
        for row in output["regions"]["us-east-1"]["vpcs"]["vpc-a"]["subnets"]
    }
    assert actual == expected
    assert output == build_network_map(reversed(entries))
