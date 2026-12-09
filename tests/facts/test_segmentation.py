"""Phase 3 facts over saved regional topology, with no AWS calls."""

from drystone.core.evidence import CollectionStatus
from drystone.facts.phase_facts import run_fact
from drystone.facts.segmentation import DESIGN, NACLS, ROUTING
from drystone.phases.loader import get_phase
from tests.facts.test_network_routing import IGWS, NATS, PEERS, route, table
from tests.facts.test_tables import entry

REGION = "us-east-1"


def reviewed(name, data, **kwargs):
    view = {(key, REGION): (entry(key, REGION, value), "saved") for key, value in data.items()}
    return run_fact(name, get_phase("phase-3"), view, regions=(REGION,), **kwargs)


def test_tier_uses_effective_associations_and_ingores_names_and_tags():
    subnets = [
        {
            "SubnetId": f"subnet-{n}",
            "VpcId": "vpc-one",
            "Name": "public",
            "AvailabilityZone": f"{REGION}a",
            "Ipv6CidrBlockAssociationSet": [{"Ipv6CidrBlock": "2001:db8:1::/64"}]
            if n == "isolated"
            else [],
        }
        for n in ("isolated", "public", "nat", "uncertain")
    ]
    explicit = table("rtb-nat", "vpc-one", "subnet-nat", route("0.0.0.0/0", NatGatewayId="nat-one"))
    explicit["Associations"].append(
        {"SubnetId": "subnet-uncertain", "AssociationState": {"State": "associating"}}
    )
    ignored = table(
        "rtb-old", "vpc-one", "subnet-isolated", route("0.0.0.0/0", GatewayId="igw-one")
    )
    ignored["Associations"][0]["AssociationState"] = {"State": "disassociated"}
    data = {
        "ec2/vpcs": [{"VpcId": "vpc-one", "CidrBlock": "10.0.0.0/16", "IsDefault": False}],
        "ec2/subnets": subnets,
        "ec2/route_tables": [
            ignored,
            explicit,
            table("rtb-main", "vpc-one", None),
            table("rtb-igw", "vpc-one", "subnet-public", route("0.0.0.0/0", GatewayId="igw-one")),
        ],
        IGWS: [
            {
                "InternetGatewayId": "igw-one",
                "Attachments": [{"VpcId": "vpc-one", "State": "available"}],
            }
        ],
        NATS: [
            {
                "NatGatewayId": "nat-one",
                "VpcId": "vpc-one",
                "SubnetId": "subnet-public",
                "State": "available",
                "ConnectivityType": "public",
                "NatGatewayAddresses": [{"PublicIp": "198.51.100.55", "Status": "succeeded"}],
            }
        ],
    }
    fact = reviewed(DESIGN, data)
    tiers = {
        row["values"]["subnet"]: row["values"]["tier"]
        for row in fact["rows"]
        if row["kind"] == "subnet"
    }
    assert tiers == {
        "subnet-isolated": "isolated",
        "subnet-public": "public",
        "subnet-nat": "private",
        "subnet-uncertain": "unknown",
    }
    isolated = next(row for row in fact["rows"] if row["values"].get("subnet") == "subnet-isolated")
    assert isolated["values"]["cidr"] == "2001:db8:1::/64"
    assert isolated["values"]["hint"] == "Name=public"
    routes = reviewed(ROUTING, data)
    assert {
        row["values"]["subnet"]: row["values"]["association"]
        for row in routes["rows"]
        if row["kind"] == "subnet_table"
    } == {
        "subnet-isolated": "main",
        "subnet-public": "explicit",
        "subnet-nat": "explicit",
        "subnet-uncertain": None,
    }


def test_blackhole_is_distinct_from_a_proven_missing_target():
    routes = [
        table(
            "rtb-a",
            "vpc-a",
            None,
            route("10.1.0.0/16", state="blackhole", VpcPeeringConnectionId="pcx-one"),
            route("10.2.0.0/16", VpcPeeringConnectionId="pcx-two"),
        )
    ]
    data = {"ec2/route_tables": routes}
    assert [row["kind"] for row in reviewed(ROUTING, data)["rows"]] == ["main_table", "blackhole"]
    data[PEERS] = []
    rows = reviewed(ROUTING, data)["rows"]
    dead = [row for row in rows if row["kind"] == "deleted_route_target"]
    assert [row["values"]["target"] for row in dead] == ["pcx-one", "pcx-two"]
    assert all((PEERS, REGION) in row["evidence_keys"] for row in dead)


def test_nacls_compare_first_match_coverage_to_allow_all_and_separate_ip_families():
    def rule(number, cidr, *, action="allow", egress=False, protocol="-1", **extra):
        return {
            "RuleNumber": number,
            "Egress": egress,
            "Protocol": protocol,
            "RuleAction": action,
            "Ipv6CidrBlock" if ":" in cidr else "CidrBlock": cidr,
            **extra,
        }

    rules = [
        rule(20, "0.0.0.0/1"),
        rule(30, "128.0.0.0/1"),
        rule(40, "10.0.0.0/8", action="deny"),
        rule(32767, "0.0.0.0/0", action="deny"),
        rule(
            5,
            "10.0.0.0/16",
            action="deny",
            egress=True,
            protocol="6",
            PortRange={"From": 443, "To": 443},
        ),
        rule(10, "0.0.0.0/0", egress=True),
        rule(20, "10.0.0.0/8", egress=True, action="deny"),
        rule(100, "::/0"),
        rule(110, "2001:db8::/32", action="deny"),
    ]
    acl = {
        "NetworkAclId": "acl-a",
        "VpcId": "vpc-a",
        "IsDefault": True,
        "Entries": rules,
        "Associations": [{"SubnetId": "subnet-a"}],
    }
    data = {"ec2/network_acls": [acl]}
    rows = reviewed(NACLS, data)["rows"]
    statuses = rows[0]["values"]
    assert (
        statuses["default"],
        statuses["in4"],
        statuses["out4"],
        statuses["in6"],
        statuses["out6"],
    ) == (
        True,
        False,
        True,
        False,
        True,
    )
    assert rows[1]["values"]["subnet"] == "subnet-a"
    assert [
        (row["values"]["deny"], row["values"]["allow"], row["values"]["allow_all"])
        for row in rows[2:]
    ] == [
        (40, 20, False),
        (110, 100, True),
    ]
    acl["Entries"] = list(reversed(rules))
    assert reviewed(NACLS, data)["rows"] == rows


def test_empty_failed_or_unconfirmed_interface_coverage_is_not_a_proposal():
    key = "ec2/network_interfaces"
    view = {(key, REGION): (entry(key, REGION, None, CollectionStatus.access_denied), "saved")}
    phase = get_phase("phase-3")
    assert not run_fact(DESIGN, phase, view, regions=(REGION,))["not_applicable"]
    view[key, REGION] = entry(key, REGION, []), "saved"
    assert not run_fact(DESIGN, phase, view)["not_applicable"]
    assert run_fact(DESIGN, phase, view, regions=(REGION,))["not_applicable"] == {
        "items": ("3.2", "3.3", "3.4", "3.5", "3.6", "3.7"),
        "reason": "no_network_interfaces_in_confirmed_regions",
        "evidence_keys": ((key, REGION),),
    }
