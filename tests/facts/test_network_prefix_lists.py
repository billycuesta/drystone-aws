"""Evaluate saved prefix lists without inferring IP addresses for AWS services."""

import pytest

from tests.facts.test_network_paths import GROUPS, REGION, ROUTES, evaluate, fixture
from tests.facts.test_network_routing import internet_fixture, route, route_decision

LISTS = "ec2/managed_prefix_lists"
SERVICE = f"com.amazonaws.{REGION}.s3"


def customer(*cidrs, ipv6=False):
    return {
        "PrefixListId": "pl-customer",
        "OwnerId": "111122223333",
        "PrefixListName": "approved-subnets",
        "AddressFamily": "IPv6" if ipv6 else "IPv4",
        "Entries": [{"Cidr": cidr} for cidr in cidrs],
    }


def aws_list(name=SERVICE):
    return {"PrefixListId": "pl-aws", "OwnerId": "AWS", "PrefixListName": name}


def prefix_route(list_id, **target):
    return {"DestinationPrefixListId": list_id, "State": "active", **target}


def source_sg(result):
    return next(row for row in result["paths"][0]["decisions"] if row["layer"] == "source_sg")


def use_prefix_group(rows, list_id):
    rule = rows[GROUPS][0]
    rule.pop("ReferencedGroupInfo", None)
    rule.pop("CidrIpv4", None)
    rule["PrefixListId"] = list_id


@pytest.mark.parametrize("ipv6", [False, True])
def test_customer_prefix_list_authorizes_only_matching_sg_peers(ipv6):
    rows = fixture(ipv6=ipv6)
    use_prefix_group(rows, "pl-customer")
    match, unrelated = ("fd00::2/128", "fd00::3/128") if ipv6 else ("10.0.2.0/24", "10.1.0.0/16")
    rows[LISTS] = [
        customer(unrelated, match, ipv6=ipv6),
        # An unreadable listing for another ID must not affect the rule.
        {**customer(), "PrefixListId": "pl-failed", "Entries": None},
    ]
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    sg = source_sg(result)
    assert sg["also_evidence"] == [LISTS]
    (rule,) = sg["rules"]
    assert (rule["prefix_list"], rule["prefix_list_label"], rule["matching_entry"]) == (
        "pl-customer",
        "approved-subnets",
        match,
    )
    for entries in [(unrelated,), ()]:
        rows[LISTS] = [customer(*entries, ipv6=ipv6)]
        assert evaluate(rows, protocol="tcp", port=88)["verdict"] == "unreachable"


@pytest.mark.parametrize("ipv6", [False, True])
def test_customer_route_uses_longest_matching_entry(ipv6):
    rows = fixture(ipv6=ipv6)
    widest, outlier, best, middle = (
        ("fd00::/56", "fd01::/64", "fd00::2/128", "fd00::2/127")
        if ipv6
        else ("10.0.0.0/8", "10.0.3.1/32", "10.0.2.1/32", "10.0.2.0/24")
    )
    routes = rows[ROUTES][0]["Routes"]
    routes.append(route(middle, state="blackhole", GatewayId="igw-dead"))
    routes.append(prefix_route("pl-customer", GatewayId="local"))
    rows[LISTS] = [customer(outlier, widest, best, ipv6=ipv6)]
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    decision = route_decision(result)
    assert decision["also_evidence"] == [LISTS]
    chosen = decision["rules"][0]
    assert (chosen["destination"], chosen["prefix_list"], chosen["matching_entry"]) == (
        "pl-customer",
        "pl-customer",
        best,
    )
    rows[LISTS] = [customer(outlier, widest, ipv6=ipv6)]
    assert evaluate(rows, protocol="tcp", port=88)["verdict"] == "unreachable"


@pytest.mark.parametrize(
    "state", [None, [], [customer("bad-cidr")], [{**customer(), "Entries": None}]]
)
def test_missing_or_unreadable_list_is_a_cited_gap(state):
    rows = fixture()
    rows[LISTS] = state
    use_prefix_group(rows, "pl-customer")
    rows[ROUTES][0]["Routes"].append(prefix_route("pl-customer", GatewayId="local"))
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "unknown"
    assert result["allowed"] == []
    assert {row["key"] for row in result["evidence_keys"]} >= {LISTS}
    for layer in (source_sg(result), route_decision(result)):
        assert layer["decision"] == "unknown"
        assert layer["rules"][0]["prefix_list"] == "pl-customer"


@pytest.mark.parametrize("endpoints", [("i-a", "i-b"), ("i-b", "internet"), ("internet", "i-b")])
def test_gateway_endpoint_routes_do_not_shadow_unrelated_paths(endpoints):
    internal = endpoints == ("i-a", "i-b")
    rows = fixture() if internal else internet_fixture()
    rows[ROUTES][0]["Routes"].extend(
        prefix_route(list_id, GatewayId=target)
        for list_id, target in (("pl-aws", "vpce-s3"), ("pl-ddb", "vpce-ddb"))
    )
    rows[LISTS] = [
        aws_list(),
        {**aws_list(f"com.amazonaws.{REGION}.dynamodb"), "PrefixListId": "pl-ddb"},
    ]
    result = evaluate(rows, *endpoints, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    decision = route_decision(result)
    expected = (
        [LISTS] if internal else sorted([LISTS, "ec2/internet_gateways", "ec2/network_interfaces"])
    )
    assert decision["also_evidence"] == expected
    assert {row["rule"] for row in decision["rules"]} == {
        "local" if internal else "internet_gateway"
    }


def test_aws_list_matches_the_named_service_not_an_ip_or_generic_internet():
    rows = internet_fixture()
    use_prefix_group(rows, "pl-aws")
    rows[LISTS] = [aws_list()]
    rows[ROUTES][0]["Routes"].append(prefix_route("pl-aws", GatewayId="vpce-s3"))
    rows["ec2/vpc_endpoints"] = [
        {
            "VpcEndpointId": "vpce-s3",
            "VpcId": "vpc-one",
            "State": "available",
            "ServiceName": SERVICE,
        }
    ]
    other = evaluate(rows, "i-b", "internet", protocol="tcp", port=88)
    assert other["verdict"] == "unreachable"
    result = evaluate(rows, "i-b", SERVICE, protocol="tcp", port=88)
    assert (
        result["verdict"] == "unknown"
    )  # Match the service range, not routing beyond the endpoint.
    for decision, action in ((source_sg(result), "allow"), (route_decision(result), "unknown")):
        rule = decision["rules"][0]
        assert (rule["action"], rule["prefix_list"], rule["prefix_list_service"]) == (
            action,
            "pl-aws",
            "s3",
        )
        assert "matching_entry" not in rule
    other = evaluate(rows, "i-b", f"com.amazonaws.{REGION}.dynamodb", protocol="tcp", port=88)
    assert source_sg(other)["decision"] == "block"
