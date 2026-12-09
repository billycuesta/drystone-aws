"""Behavioral contract for the network map."""

import json
from datetime import UTC, datetime

import pytest

from drystone.audit.raw import SECRET_FIELD_PLACEHOLDER
from drystone.core.evidence import EvidenceEntry
from drystone.facts.network import build_network_map

NOW = datetime(2025, 1, 1, tzinfo=UTC)
REGION = "us-east-1"


def entry(key, records, region=REGION, status="collected"):
    return EvidenceEntry(
        key=f"ec2/{key}",
        region=region,
        status=status,
        data=records,
        api_calls=("ec2:DescribeVpcs",),
        collected_at=NOW,
        **(
            {"error_code": "AccessDenied", "error_message": "denied"}
            if status != "collected"
            else {}
        ),
    )


def base(*extra, routes=(), associations=(), gateways=()):
    return [
        entry("vpcs", [{"VpcId": "vpc-a", "CidrBlock": "10.0.0.0/16", "IsDefault": False}]),
        entry(
            "subnets",
            [
                {
                    "SubnetId": "subnet-a",
                    "VpcId": "vpc-a",
                    "CidrBlock": "10.0.1.0/24",
                    "AvailabilityZone": "us-east-1a",
                }
            ],
        ),
        entry(
            "route_tables",
            [
                {
                    "RouteTableId": "rtb-main",
                    "VpcId": "vpc-a",
                    "Associations": [{"Main": True}],
                    "Routes": list(routes),
                },
                *associations,
            ],
        ),
        entry("internet_gateways", list(gateways)),
        entry("nat_gateways", []),
        entry("egress_only_internet_gateways", []),
        *extra,
    ]


def subnet(entries):
    return build_network_map(entries)["regions"][REGION]["vpcs"]["vpc-a"]["subnets"][0]


def test_missing_vpcs_are_unknown_not_empty():
    region = build_network_map([entry("subnets", [])])["regions"][REGION]
    assert region["vpcs"] is None
    assert "ec2/vpcs" in region["unknown_inputs"]


def test_vpc_identity_and_unknown_subnets():
    region = build_network_map(
        [
            entry(
                "vpcs",
                [
                    {
                        "VpcId": "vpc-a",
                        "CidrBlock": "10.0.0.0/16",
                        "CidrBlockAssociationSet": [{"CidrBlock": "10.1.0.0/16"}],
                    }
                ],
            )
        ]
    )["regions"][REGION]
    vpc = region["vpcs"]["vpc-a"]
    assert vpc["cidr_blocks"] == ["10.0.0.0/16", "10.1.0.0/16"]
    assert vpc["is_default"] is None
    assert vpc["subnets"] is None
    assert vpc["connections"]["peerings"] is None
    assert "ec2/subnets" in region["unknown_inputs"]


def test_vpc_map_includes_ipv4_and_ipv6_cidr_blocks():
    entries = [
        entry(
            "vpcs",
            [
                {
                    "VpcId": "vpc-a",
                    "CidrBlock": "10.0.0.0/16",
                    "CidrBlockAssociationSet": [{"CidrBlock": "10.1.0.0/16"}],
                    "Ipv6CidrBlockAssociationSet": [
                        {"Ipv6CidrBlock": "2001:db8::/56"},
                        {"Ipv6CidrBlock": "2001:db8:1::/56"},
                    ],
                }
            ],
        )
    ]
    vpc = build_network_map(entries)["regions"][REGION]["vpcs"]["vpc-a"]
    assert vpc["cidr_blocks"] == sorted(
        [
            "10.0.0.0/16",
            "10.1.0.0/16",
            "2001:db8::/56",
            "2001:db8:1::/56",
        ]
    )


@pytest.mark.parametrize("destination", ["DestinationCidrBlock", "DestinationIpv6CidrBlock"])
def test_explicit_igw_route_overrides_main_and_is_public(destination):
    address = "0.0.0.0/0" if destination == "DestinationCidrBlock" else "::/0"
    entries = base(
        associations=[
            {
                "RouteTableId": "rtb-explicit",
                "VpcId": "vpc-a",
                "Associations": [{"SubnetId": "subnet-a"}],
                "Routes": [{destination: address, "GatewayId": "igw-a"}],
            }
        ],
        gateways=[{"InternetGatewayId": "igw-a", "Attachments": [{"VpcId": "vpc-a"}]}],
    )
    assert subnet(entries)["route_table_id"] == "rtb-explicit"
    assert subnet(entries)["classification"] == "public"


def test_main_table_used_without_explicit_association():
    row = subnet(
        base(
            routes=[{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-a"}],
            gateways=[{"InternetGatewayId": "igw-a", "Attachments": [{"VpcId": "vpc-a"}]}],
        )
    )
    assert (row["route_table_id"], row["classification"]) == ("rtb-main", "public")


@pytest.mark.parametrize(
    "target,field,key",
    [
        ("nat-a", "NatGatewayId", "nat_gateways"),
        ("eigw-a", "EgressOnlyInternetGatewayId", "egress_only_internet_gateways"),
    ],
)
def test_nat_and_egress_only_routes_are_private_with_egress(target, field, key):
    entries = base(routes=[{"DestinationIpv6CidrBlock": "::/0", field: target}])
    gateway = {
        field: target,
        **(
            {"Attachments": [{"VpcId": "vpc-a"}]}
            if key == "egress_only_internet_gateways"
            else {"VpcId": "vpc-a", "State": "available"}
        ),
    }
    entries = [entry(key, [gateway]) if e.key == f"ec2/{key}" else e for e in entries]
    assert subnet(entries)["classification"] == "private_with_egress"


def test_no_default_route_is_isolated():
    assert (
        subnet(base(routes=[{"DestinationCidrBlock": "10.0.0.0/8", "GatewayId": "igw-a"}]))[
            "classification"
        ]
        == "isolated"
    )


@pytest.mark.parametrize(
    "target_type,target_id",
    [
        ("TransitGatewayId", "tgw-a"),
        ("NetworkInterfaceId", "eni-a"),
        ("InstanceId", "i-a"),
        ("GatewayId", "vpce-a"),
        ("VpcEndpointId", "vpce-a"),
        ("GatewayId", "vgw-a"),
        ("VpcPeeringConnectionId", "pcx-a"),
        ("LocalGatewayId", "lgw-a"),
        ("CarrierGatewayId", "cagw-a"),
    ],
)
def test_other_active_default_route_is_not_isolated(target_type, target_id):
    row = subnet(base(routes=[{"DestinationCidrBlock": "0.0.0.0/0", target_type: target_id}]))
    assert row["classification"] == "default_route_other"
    assert {
        "type": target_type,
        "id": target_id,
        "state": "active",
        "blackhole": False,
    } in row["default_route_targets"]


def test_blackhole_default_route_is_listed_but_does_not_count_as_egress():
    row = subnet(
        base(
            routes=[
                {
                    "DestinationCidrBlock": "0.0.0.0/0",
                    "TransitGatewayId": "tgw-a",
                    "State": "blackhole",
                }
            ]
        )
    )
    assert row["classification"] == "isolated"
    assert row["default_route_targets"] == [
        {"type": "TransitGatewayId", "id": "tgw-a", "state": "blackhole", "blackhole": True}
    ]


@pytest.mark.parametrize("nat_state", ["deleted", "failed"])
def test_deleted_or_failed_nat_gateway_does_not_provide_egress(nat_state):
    entries = base(routes=[{"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-a"}])
    entries = [
        entry("nat_gateways", [{"NatGatewayId": "nat-a", "VpcId": "vpc-a", "State": nat_state}])
        if item.key == "ec2/nat_gateways"
        else item
        for item in entries
    ]
    row = subnet(entries)
    assert row["classification"] == "default_route_other"
    assert row["default_route_targets"][0]["state"] == "active"
    assert row["default_route_targets"][0]["gateway_state"] == nat_state


def test_non_collected_route_table_is_unknown():
    entries = [
        entry("route_tables", None, status="access_denied") if e.key == "ec2/route_tables" else e
        for e in base()
    ]
    assert subnet(entries)["classification"] == "unknown"
    assert subnet(entries)["route_table_id"] is None
    assert "ec2/route_tables" in build_network_map(entries)["regions"][REGION]["unknown_inputs"]


def test_missing_gateway_input_makes_default_route_unknown():
    entries = [
        e
        for e in base(routes=[{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-a"}])
        if e.key != "ec2/internet_gateways"
    ]
    assert subnet(entries)["classification"] == "unknown"


def test_connections_attach_to_correct_vpcs():
    entries = base(
        entry(
            "vpc_peering_connections",
            [
                {
                    "VpcPeeringConnectionId": "pcx-a",
                    "Status": {"Code": "active"},
                    "RequesterVpcInfo": {"VpcId": "vpc-a", "OwnerId": "111"},
                    "AccepterVpcInfo": {"VpcId": "vpc-b", "OwnerId": "222"},
                }
            ],
        ),
        entry(
            "transit_gateway_vpc_attachments",
            [
                {
                    "TransitGatewayAttachmentId": "tgw-attach-a",
                    "TransitGatewayId": "tgw-a",
                    "ResourceType": "vpc",
                    "VpcId": "vpc-a",
                    "State": "available",
                }
            ],
        ),
        entry("vpn_gateways", [{"VpnGatewayId": "vgw-a", "VpcAttachments": [{"VpcId": "vpc-a"}]}]),
        entry(
            "vpn_connections",
            [{"VpnConnectionId": "vpn-a", "VpnGatewayId": "vgw-a", "State": "available"}],
        ),
        entry(
            "vpc_endpoints",
            [
                {
                    "VpcEndpointId": "vpce-a",
                    "VpcId": "vpc-b",
                    "ServiceName": "com.amazonaws.us-east-1.s3",
                }
            ],
        ),
    )
    entries[0] = entry("vpcs", [{"VpcId": "vpc-a"}, {"VpcId": "vpc-b"}])
    vpcs = build_network_map(entries)["regions"][REGION]["vpcs"]
    a, b = vpcs["vpc-a"]["connections"], vpcs["vpc-b"]["connections"]
    assert a["peerings"][0]["peer_vpc_id"] == "vpc-b"
    assert a["peerings"][0]["state"] == "active"
    assert a["peerings"][0]["active"] is True
    assert a["peerings"][0]["peer_account_id"] == "222"
    assert b["peerings"][0]["peer_vpc_id"] == "vpc-a"
    assert b["peerings"][0]["peer_account_id"] == "111"
    assert a["transit_gateway_attachments"][0]["TransitGatewayId"] == "tgw-a"
    assert a["transit_gateway_attachments"][0]["State"] == "available"
    assert a["virtual_private_gateways"][0]["VpnGatewayId"] == "vgw-a"
    assert a["vpn_connections"][0]["VpnConnectionId"] == "vpn-a"
    assert a["vpn_connections"][0]["State"] == "available"
    assert b["vpn_connections"] == []
    assert b["endpoints_by_service"]["com.amazonaws.us-east-1.s3"][0]["VpcEndpointId"] == "vpce-a"


@pytest.mark.parametrize("status", ["deleted", "rejected"])
def test_deleted_or_rejected_peering_retains_inactive_state(status):
    entries = base(
        entry(
            "vpc_peering_connections",
            [
                {
                    "VpcPeeringConnectionId": "pcx-a",
                    "Status": {"Code": status},
                    "RequesterVpcInfo": {"VpcId": "vpc-a", "OwnerId": "111"},
                    "AccepterVpcInfo": {"VpcId": "vpc-b", "OwnerId": "222"},
                }
            ],
        )
    )
    peer = build_network_map(entries)["regions"][REGION]["vpcs"]["vpc-a"]["connections"][
        "peerings"
    ][0]
    assert peer["state"] == status
    assert peer["active"] is False


def test_missing_gateway_evidence_does_not_claim_no_vpn_connections():
    entries = base(
        entry("vpn_connections", [{"VpnConnectionId": "vpn-a", "VpnGatewayId": "vgw-a"}])
    )
    connections = build_network_map(entries)["regions"][REGION]["vpcs"]["vpc-a"]["connections"]
    assert connections["vpn_connections"] is None
    assert connections["virtual_private_gateways"] is None


def test_network_map_preserves_vpn_secret_placeholders_without_secret_values():
    from drystone.collect.aws.network_topology import _redact_vpn_connections

    secrets = ("vpn-map-xml-secret", "vpn-map-psk-secret")
    vpn = {
        "VpnConnectionId": "vpn-a",
        "VpnGatewayId": "vgw-a",
        "CustomerGatewayConfiguration": secrets[0],
        "Options": {"TunnelOptions": [{"PreSharedKey": secrets[1]}]},
    }
    entries = base(
        entry("vpn_gateways", [{"VpnGatewayId": "vgw-a", "VpcAttachments": [{"VpcId": "vpc-a"}]}]),
        entry("vpn_connections", _redact_vpn_connections([vpn])),
    )

    result = build_network_map(entries)
    serialized = json.dumps(result, sort_keys=True)

    assert all(secret not in serialized for secret in secrets)
    assert serialized.count(SECRET_FIELD_PLACEHOLDER) == 2


def test_multiple_regions_and_input_order_are_deterministic():
    entries = base(entry("vpc_peering_connections", [])) + [entry("vpcs", [], region="eu-west-1")]
    first = build_network_map(entries)
    assert first == build_network_map(reversed(entries))
    assert list(first["regions"]) == ["eu-west-1", REGION]
    assert first["regions"]["eu-west-1"]["vpcs"] == {}
