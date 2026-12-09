"""Routing through saved VPC topology and to the public internet."""

import pytest

from drystone.facts.network_paths import network_path
from tests.facts.test_network_paths import (
    ACLS,
    ENIS,
    GROUPS,
    REGION,
    ROUTES,
    acl_rule,
    entry,
    evaluate,
    fixture,
)

PEERS = "ec2/vpc_peering_connections"
IGWS = "ec2/internet_gateways"
EIGWS = "ec2/egress_only_internet_gateways"
NATS = "ec2/nat_gateways"
TGWS = "ec2/transit_gateways"
VGWS = "ec2/vpn_gateways"
OWNER = "111122223333"


def route(destination, *, state="active", **target):
    key = "DestinationIpv6CidrBlock" if ":" in destination else "DestinationCidrBlock"
    return {key: destination, "State": state, **target}


def table(name, vpc, subnet, *routes):
    return {
        "RouteTableId": name,
        "VpcId": vpc,
        "Associations": [{"SubnetId": subnet}] if subnet else [{"Main": True}],
        "Routes": list(routes),
    }


def peered_fixture(*, ipv6=False):
    rows = fixture(ipv6=ipv6)
    cidrs = ("fd00::1/128", "fd00::2/128") if ipv6 else ("10.0.1.0/24", "10.0.2.0/24")
    rows[ENIS][1]["VpcId"] = rows[ACLS][1]["VpcId"] = "vpc-two"
    for rule, vpc in zip(rows[GROUPS], ("vpc-two", "vpc-one"), strict=True):
        rule["ReferencedGroupInfo"].update(VpcId=vpc, VpcPeeringConnectionId="pcx-one")
    rows[ROUTES] = [
        table("rtb-a", "vpc-one", "subnet-a", route(cidrs[1], VpcPeeringConnectionId="pcx-one")),
        table("rtb-b", "vpc-two", None, route(cidrs[0], VpcPeeringConnectionId="pcx-one")),
    ]
    rows[PEERS] = [
        {
            "VpcPeeringConnectionId": "pcx-one",
            "Status": {"Code": "active"},
            "RequesterVpcInfo": {"VpcId": "vpc-one", "OwnerId": OWNER, "Region": REGION},
            "AccepterVpcInfo": {"VpcId": "vpc-two", "OwnerId": OWNER, "Region": REGION},
        }
    ]
    return rows


def internet_fixture(*, ipv6=False):
    rows = fixture(ipv6=ipv6)
    iface = rows[ENIS][1]
    if ipv6:
        iface["Ipv6Addresses"] = [{"Ipv6Address": "2600:1f00::42"}]
        rows["ec2/subnets"] = [
            {
                "SubnetId": "subnet-b",
                "VpcId": "vpc-one",
                "Ipv6CidrBlockAssociationSet": [
                    {
                        "Ipv6CidrBlock": "2600:1f00::/64",
                        "Ipv6AddressAttribute": "public",
                    }
                ],
            }
        ]
    else:
        iface["Association"] = {"PublicIp": "198.51.100.42"}
    for rule in rows[GROUPS]:
        del rule["ReferencedGroupInfo"]
        rule["CidrIpv6" if ipv6 else "CidrIpv4"] = "::/0" if ipv6 else "0.0.0.0/0"
    rows[GROUPS][0]["GroupId"] = "sg-b"
    rows[ROUTES][0]["Routes"].append(route("::/0" if ipv6 else "0.0.0.0/0", GatewayId="igw-one"))
    rows[IGWS] = [
        {
            "InternetGatewayId": "igw-one",
            "Attachments": [{"VpcId": "vpc-one", "State": "available"}],
        }
    ]
    return rows


def route_decision(result):
    return next(row for row in result["paths"][0]["decisions"] if row["layer"] == "route")


@pytest.mark.parametrize("ipv6", [False, True])
def test_peering_checks_both_tables_and_group_references(ipv6):
    rows = peered_fixture(ipv6=ipv6)
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    decision = route_decision(result)
    assert decision["also_evidence"] == [PEERS]
    assert [(r["table"], r["target"], r["direction"]) for r in decision["rules"]] == [
        ("rtb-a", "pcx-one", "forward"),
        ("rtb-b", "pcx-one", "return"),
    ]
    rows[ACLS][1]["Entries"].append(acl_rule(5, True, 1024, action="deny", ipv6=ipv6))
    assert evaluate(rows, protocol="tcp", port=88)["verdict"] == "unreachable"
    rows[ROUTES][1]["Routes"].clear()
    result = evaluate(rows, protocol="tcp", port=88)
    assert route_decision(result)["rules"][1]["rule"] == "no_matching_route"


def test_peering_gap_deleted_and_other_account_are_distinct():
    rows = peered_fixture()
    rows[PEERS][0]["AccepterVpcInfo"]["OwnerId"] = "999988887777"
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["visibility_limits"] == ["cross_account_peering"]
    rows[PEERS][0]["Status"]["Code"] = "deleted"
    assert evaluate(rows, protocol="tcp", port=88)["verdict"] == "unreachable"
    rows[PEERS] = None
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["visibility_limits"] == ["missing_evidence"]
    assert {r["target"] for r in route_decision(result)["rules"]} == {"pcx-one"}


@pytest.mark.parametrize(
    ("key", "target", "object_id", "ready", "limit"),
    [
        (
            TGWS,
            {"TransitGatewayId": "tgw-one"},
            {"TransitGatewayId": "tgw-one"},
            "available",
            "transit_gateway",
        ),
        (
            VGWS,
            {"GatewayId": "vgw-one"},
            {
                "VpnGatewayId": "vgw-one",
                "VpcAttachments": [{"VpcId": "vpc-one", "State": "attached"}],
            },
            "available",
            "vpn_or_direct_connect",
        ),
    ],
)
def test_boundary_target_requires_visible_usable_gateway(key, target, object_id, ready, limit):
    rows = fixture()
    rows[ROUTES][0]["Routes"].append(route("10.0.2.0/24", **target))
    rows[key] = [{**object_id, "State": ready}]
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "unknown"
    assert result["visibility_limits"] == [limit]
    rows[key][0]["State"] = "deleted"
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "unreachable"
    assert route_decision(result)["rules"][0]["destination"] == "10.0.2.0/24"
    rows[key] = []
    assert evaluate(rows, protocol="tcp", port=88)["verdict"] == "unreachable"
    rows[key] = None
    assert evaluate(rows, protocol="tcp", port=88)["visibility_limits"] == ["missing_evidence"]


@pytest.mark.parametrize("ipv6", [False, True])
@pytest.mark.parametrize("ingress", [False, True])
def test_internet_gateway_path(ipv6, ingress):
    rows = internet_fixture(ipv6=ipv6)
    endpoints = ("internet", "i-b") if ingress else ("i-b", "internet")
    result = evaluate(rows, *endpoints, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    assert result["allowed"] == [{"protocol": "tcp", "ports": [[88, 88]]}]
    assert [r["direction"] for r in route_decision(result)["rules"]] == [
        "return" if ingress else "forward"
    ]
    assert {ref["key"] for ref in result["evidence_keys"]} == (
        {ENIS, ROUTES, IGWS, ACLS, GROUPS} | ({"ec2/subnets"} if ipv6 else set())
    )
    rows[ROUTES][0]["Routes"].pop()
    assert evaluate(rows, *endpoints, protocol="tcp", port=88)["verdict"] == "unreachable"


def test_ipv4_public_ip_must_belong_to_the_address_and_sg_must_cover_the_internet():
    rows = internet_fixture()
    iface = rows[ENIS][1]
    del iface["Association"]
    assert evaluate(rows, "internet", "i-b", protocol="tcp", port=88)["verdict"] == "unreachable"
    iface["PrivateIpAddresses"] = [
        {"PrivateIpAddress": "10.0.2.2", "Association": {"PublicIp": "198.51.100.43"}}
    ]
    result = evaluate(rows, "internet", "i-b", protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    assert [
        pair["addresses"] for pair in result["paths"][0]["address_pairs"] if pair["allowed"]
    ] == [["0.0.0.0/0", "198.51.100.43"]]
    rows[GROUPS][1]["CidrIpv4"] = "0.0.0.0/8"
    assert evaluate(rows, "internet", "i-b", protocol="tcp", port=88)["verdict"] == "unreachable"


def test_egress_only_gateway_and_internet_acl_return():
    rows = internet_fixture(ipv6=True)
    rows[ROUTES][0]["Routes"][-1] = route("::/0", EgressOnlyInternetGatewayId="eigw-one")
    rows[EIGWS] = [
        {
            "EgressOnlyInternetGatewayId": "eigw-one",
            "Attachments": [{"VpcId": "vpc-one", "State": "attached"}],
        }
    ]
    assert evaluate(rows, "internet", "i-b", protocol="tcp", port=88)["verdict"] == "unreachable"
    assert evaluate(rows, "i-b", "internet", protocol="tcp", port=88)["verdict"] == "reachable"
    rows[ACLS][1]["Entries"].append(acl_rule(10, False, 1024, action="deny", ipv6=True))
    assert evaluate(rows, "i-b", "internet", protocol="tcp", port=88)["verdict"] == "unreachable"


def test_nat_egress_requires_public_nat_and_its_own_subnet_route():
    rows = internet_fixture()
    del rows[ENIS][1]["Association"]
    rows[ROUTES].append(
        table("rtb-private", "vpc-one", "subnet-b", route("0.0.0.0/0", NatGatewayId="nat-one"))
    )
    rows[NATS] = [
        {
            "NatGatewayId": "nat-one",
            "VpcId": "vpc-one",
            "SubnetId": "subnet-a",
            "State": "available",
            "ConnectivityType": "public",
            "NatGatewayAddresses": [{"PublicIp": "198.51.100.2"}],
        }
    ]
    result = evaluate(rows, "i-b", "internet", protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    assert [(r["table"], r["target"]) for r in route_decision(result)["rules"]] == [
        ("rtb-private", "nat-one"),
        ("rtb-main", "igw-one"),
    ]
    rows[ACLS][0]["Entries"].append(acl_rule(5, False, 1024, action="deny"))
    blocked = evaluate(rows, "i-b", "internet", protocol="tcp", port=88)
    assert blocked["verdict"] == "unreachable"
    assert any(
        decision["layer"] == "nat_public_acl" and decision["decision"] == "block"
        for decision in blocked["paths"][0]["decisions"]
    )
    rows[ACLS][0]["Entries"].pop()
    rows[ROUTES][0]["Routes"].pop()
    assert evaluate(rows, "i-b", "internet", protocol="tcp", port=88)["verdict"] == "unreachable"
    rows[ROUTES][0]["Routes"].append(route("0.0.0.0/0", NatGatewayId="nat-one"))
    assert evaluate(rows, "i-b", "internet", protocol="tcp", port=88)["verdict"] == "unreachable"


def test_inter_region_peering_keeps_its_regional_evidence():
    rows = peered_fixture()
    remote = "us-east-1"
    rows[PEERS][0]["AccepterVpcInfo"]["Region"] = remote
    rows[GROUPS][0].pop("ReferencedGroupInfo")
    rows[GROUPS][0]["CidrIpv4"] = "10.0.2.0/24"
    rows[GROUPS][1].pop("ReferencedGroupInfo")
    rows[GROUPS][1]["CidrIpv4"] = "10.0.1.0/24"
    entries = [
        entry(key, [row], region)
        for key in (ENIS, GROUPS, ACLS, ROUTES)
        for row, region in zip(rows[key], (REGION, remote), strict=True)
    ] + [entry(PEERS, rows[PEERS], region) for region in (REGION, remote)]
    result = network_path(entries, "i-a", "i-b", protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    assert {tuple(ref.values()) for ref in route_decision(result)["evidence_refs"]} == {
        (key, region) for key in (ROUTES, PEERS) for region in (REGION, remote)
    }
    assert route_decision(result)["rules"][1]["region"] == remote
    entries.remove(next(row for row in entries if row.key == PEERS and row.region == remote))
    assert network_path(entries, "i-a", "i-b", protocol="tcp", port=88)["verdict"] == "unknown"


def test_lpm_recomputes_fallback_when_a_shadowing_route_is_removed():
    rows = fixture()
    routes = rows[ROUTES][0]["Routes"]
    routes.append(route("10.0.2.1/32", state="blackhole", TransitGatewayId="tgw-bad"))
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "unreachable"
    assert route_decision(result)["rules"][0]["destination"] == "10.0.2.1/32"
    routes.pop()
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    assert route_decision(result)["rules"][0]["destination"] == "10.0.0.0/16"


def test_local_gateway_id_does_not_alias_the_local_route():
    rows = fixture()
    rows[ROUTES][0]["Routes"].append(route("10.0.2.1/32", GatewayId="local-abc"))
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "unknown"
    assert result["visibility_limits"] == ["unsupported_route_target"]


def test_ipv6_global_unicast_is_not_necessarily_public():
    rows = internet_fixture(ipv6=True)
    association = rows["ec2/subnets"][0]["Ipv6CidrBlockAssociationSet"][0]
    association["Ipv6AddressAttribute"] = "private"
    assert evaluate(rows, "internet", "i-b", protocol="tcp", port=88)["verdict"] == "unreachable"
    del association["Ipv6AddressAttribute"]
    result = evaluate(rows, "internet", "i-b", protocol="tcp", port=88)
    assert result["verdict"] == "unknown"
    assert result["visibility_limits"] == ["missing_evidence"]


def test_internet_gateway_block_and_gap_and_prefix_list():
    rows = internet_fixture()
    rows[IGWS] = None
    result = evaluate(rows, "internet", "i-b", protocol="tcp", port=88)
    assert result["visibility_limits"] == ["missing_evidence"]
    assert route_decision(result)["rules"][0]["target"] == "igw-one"
    rows[IGWS] = []
    assert evaluate(rows, "internet", "i-b", protocol="tcp", port=88)["verdict"] == "unreachable"
    rows[ROUTES][0]["Routes"].append({"DestinationPrefixListId": "pl-not-resolved"})
    result = evaluate(rows, "internet", "i-b", protocol="tcp", port=88)
    assert result["visibility_limits"] == ["prefix_list"]


def test_narrow_internet_acl_deny_is_not_ignored_by_wildcard_evaluation():
    rows = internet_fixture()
    deny = acl_rule(10, False, 88, 88, action="deny")
    deny["CidrBlock"] = "198.51.100.0/24"
    rows[ACLS][1]["Entries"].append(deny)
    result = evaluate(rows, "internet", "i-b", protocol="tcp", port=88)
    assert result["verdict"] == "unknown"
    assert result["visibility_limits"] == ["internet_acl_range"]
