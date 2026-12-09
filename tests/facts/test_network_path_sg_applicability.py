"""Security group applicability in saved interface evidence."""

import pytest

from drystone.facts.network_paths import network_path
from tests.facts.test_network_paths import (
    ENIS,
    GROUPS,
    REGION,
    ROUTES,
    eni,
    entry,
    evaluate,
    fixture,
)
from tests.facts.test_network_routing import NATS, internet_fixture, route, route_decision, table


def sg_decision(result, side):
    return next(row for row in result["paths"][0]["decisions"] if row["layer"] == f"{side}_sg")


def assert_not_applicable(result, side, interface_type, span):
    decision = sg_decision(result, side)
    assert decision["decision"] == "allow"
    assert decision["evidence_key"] == ENIS
    assert decision["evidence_refs"] == [{"key": ENIS, "region": REGION}]
    assert decision["rules"] == [
        {
            "rule": "security_groups_not_applicable",
            "interface_type": interface_type,
            "action": "allow",
            "protocol": "tcp",
            "ports": [span],
        }
    ]


NAT_TYPES = ("natGateway", "nat_gateway")


def assert_nat_destination_blocked(result, interface_type, *, region=REGION):
    assert result["verdict"] == "unreachable"
    assert result["allowed"] == []
    assert result["visibility_limits"] == []
    (path,) = result["paths"]
    assert path["verdict"] == "unreachable"
    assert not any(pair["allowed"] for pair in path.get("address_pairs", ()))
    (decision,) = [row for row in path["decisions"] if row["layer"] == "destination_interface"]
    assert decision["decision"] == "block"
    assert decision["evidence_key"] == ENIS
    ref = {"key": ENIS, "region": region}
    assert decision["evidence_refs"] == [ref]
    assert ref in result["evidence_keys"]
    assert decision["rules"] == [
        {
            "rule": "nat_gateway_accepts_no_inbound",
            "interface_type": interface_type,
            "action": "block",
            "ports": [],
        }
    ]


@pytest.mark.parametrize(
    "interface_type",
    [
        *NAT_TYPES,
        "gateway_load_balancer",
        "gateway_load_balancer_endpoint",
        "transit_gateway",
        "network_load_balancer",
    ],
)
@pytest.mark.parametrize("side", ["source", "destination"])
@pytest.mark.parametrize("ipv6", [False, True])
def test_exempt_interface_passes_all_ports_but_peer_sg_still_applies(interface_type, side, ipv6):
    rows = fixture(ipv6=ipv6)
    index = 0 if side == "source" else 1
    rows[ENIS][index].update(InterfaceType=interface_type, Groups=[])
    rule = rows[GROUPS][1 - index]
    del rule["ReferencedGroupInfo"]
    rule.update({"CidrIpv6": "fd00::/64"} if ipv6 else {"CidrIpv4": "10.0.0.0/16"})

    result = evaluate(rows, protocol="tcp")
    if side == "destination" and interface_type in NAT_TYPES:
        assert_nat_destination_blocked(result, interface_type)
        return
    assert result["verdict"] == "reachable"
    assert result["visibility_limits"] == []
    assert result["allowed"] == [{"protocol": "tcp", "ports": [[rule["FromPort"], rule["ToPort"]]]}]
    assert_not_applicable(result, side, interface_type, [0, 65535])


@pytest.mark.parametrize("ipv6", [False, True])
@pytest.mark.parametrize("ingress", [False, True])
def test_group_free_nlb_at_internet_boundary_without_sg_rule_evidence(ipv6, ingress):
    rows = internet_fixture(ipv6=ipv6)
    rows[ENIS][1].update(InterfaceType="network_load_balancer", Groups=[])
    del rows[GROUPS]
    endpoints = ("internet", "eni-bbb") if ingress else ("eni-bbb", "internet")

    result = evaluate(rows, *endpoints, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    assert_not_applicable(
        result, "destination" if ingress else "source", "network_load_balancer", [88, 88]
    )
    assert {ref["key"] for ref in result["evidence_keys"]}.isdisjoint({GROUPS})


@pytest.mark.parametrize("interface_type", NAT_TYPES)
@pytest.mark.parametrize("ipv6", [False, True])
def test_internet_ingress_to_nat_is_blocked(interface_type, ipv6):
    rows = internet_fixture(ipv6=ipv6)
    rows[ENIS][1].update(InterfaceType=interface_type, Groups=[])

    result = evaluate(rows, "internet", "eni-bbb", protocol="tcp", port=88)
    assert_nat_destination_blocked(result, interface_type)


def test_nat_destination_blocks_even_without_usable_source_network_evidence():
    rows = fixture()
    del rows[ENIS][0]["PrivateIpAddress"]
    rows[ENIS][1].update(InterfaceType="nat_gateway", Groups=[])
    remote = "us-east-1"
    entries = [entry(ENIS, [rows[ENIS][0]]), entry(ENIS, [rows[ENIS][1]], region=remote)]

    result = network_path(entries, "eni-aaa", "eni-bbb")
    assert_nat_destination_blocked(result, "nat_gateway", region=remote)


@pytest.mark.parametrize("interface_type", ["natGateway", "nat_gateway"])
def test_public_nat_eni_and_workload_egress_via_nat(interface_type):
    rows = internet_fixture()
    del rows[ENIS][1]["Association"]
    rows[ENIS].append(
        eni(
            "nat",
            "10.0.1.30",
            "subnet-a",
            [],
            InterfaceType=interface_type,
            Association={"PublicIp": "198.51.100.2"},
        )
    )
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
            "NatGatewayAddresses": [{"NetworkInterfaceId": "eni-nat", "PublicIp": "198.51.100.2"}],
        }
    ]
    workload = evaluate(rows, "i-b", "internet", protocol="tcp", port=88)
    assert workload["verdict"] == "reachable"
    assert [r["rule"] for r in route_decision(workload)["rules"]] == [
        "nat_gateway",
        "internet_gateway",
    ]

    gateway = evaluate(rows, "eni-nat", "internet", protocol="tcp", port=88)
    assert gateway["verdict"] == "reachable"
    assert_not_applicable(gateway, "source", interface_type, [88, 88])

    rows[ENIS][1]["Groups"] = []
    without_groups = evaluate(rows, "i-b", "internet", protocol="tcp", port=88)
    assert without_groups["verdict"] == "unknown"
    assert without_groups["visibility_limits"] == ["missing_evidence"]


@pytest.mark.parametrize("interface_type", ["interface", "vpc_endpoint", None])
@pytest.mark.parametrize("empty", [False, True])
def test_empty_or_missing_groups_on_other_types_is_missing_evidence(interface_type, empty):
    rows = internet_fixture()
    iface = rows[ENIS][1]
    del iface["InterfaceType"]
    del iface["Groups"]
    if interface_type is not None:
        iface["InterfaceType"] = interface_type
    if empty:
        iface["Groups"] = []

    result = evaluate(rows, "internet", "eni-bbb", protocol="tcp", port=88)
    assert result["verdict"] == "unknown"
    assert result["visibility_limits"] == ["missing_evidence"]
    assert sg_decision(result, "destination")["evidence_key"] == GROUPS


def test_nlb_with_groups_uses_their_rules_and_needs_attachment_evidence():
    rows = internet_fixture()
    rows[ENIS][1]["InterfaceType"] = "network_load_balancer"

    def ingress(port):
        return evaluate(rows, "internet", "eni-bbb", protocol="tcp", port=port)

    allowed = ingress(88)
    assert allowed["verdict"] == "reachable"
    decision = sg_decision(allowed, "destination")
    assert decision["evidence_key"] == GROUPS
    assert decision["rules"][0]["rule"] == "sgr-in"
    assert ingress(443)["verdict"] == "unreachable"
    del rows[ENIS][1]["Groups"]
    assert ingress(88)["visibility_limits"] == ["missing_evidence"]
    rows[ENIS][1]["Groups"] = [{}]
    assert ingress(88)["visibility_limits"] == ["missing_evidence"]
