"""Security group observations over regional snapshot fixtures."""

from drystone.core.evidence import CollectionStatus
from drystone.facts.phase_facts import run_fact
from drystone.phases.loader import get_phase
from tests.facts.test_network_routing import IGWS, route, table
from tests.facts.test_tables import entry

EAST, WEST = "us-east-1", "us-west-2"
GROUPS = "inventory/ec2_security_groups"
RULES = "ec2/security_group_rules"
ENIS = "ec2/network_interfaces"
PREFIXES = "ec2/managed_prefix_lists"
VPCS = "ec2/vpcs"
SUBNETS = "ec2/subnets"
ROUTES = "ec2/route_tables"


def rule(identifier, group="sg-app", protocol="tcp", *, egress=False, ports=(443, 443), **source):
    row = {
        "SecurityGroupRuleId": f"sgr-{identifier}",
        "GroupId": group,
        "IpProtocol": protocol,
        "IsEgress": egress,
        **source,
    }
    if ports is not None:
        row.update(FromPort=ports[0], ToPort=ports[1])
    return row


def group(identifier, *, name="application", vpc="vpc-one"):
    return {"GroupId": identifier, "GroupName": name, "VpcId": vpc}


def eni(identifier, *groups, subnet="subnet-public", **fields):
    return {
        "NetworkInterfaceId": f"eni-{identifier}",
        "VpcId": "vpc-one",
        "SubnetId": subnet,
        "Groups": [{"GroupId": g} for g in groups],
        **fields,
    }


def reviewed(name, data, *, other=None, **filters):
    view = {}
    for region, sources in [(EAST, data), (WEST, other or {})]:
        for key, value in sources.items():
            record = (
                entry(key, region, None, value)
                if isinstance(value, CollectionStatus)
                else entry(key, region, value)
            )
            view[key, region] = record, "linked" if key == GROUPS else "full"
    return run_fact(
        f"drystone.facts.segmentation:{name}",
        get_phase("phase-3"),
        view,
        regions=(WEST, EAST),
        **filters,
    )


def test_ingress_breadth_keeps_distinct_reasons_and_evaluates_prefix_lists():
    rules = [
        rule("supernet", CidrIpv4="10.0.0.0/8"),
        rule("secondary", protocol="-1", ports=None, CidrIpv4="172.16.0.0/16"),
        rule("world-v6", CidrIpv6="::/0"),
        rule("all-ports", ports=(0, 65535), ReferencedGroupInfo={"GroupId": "sg-peer"}),
        rule("all-protocols", protocol=-1, ports=None, ReferencedGroupInfo={"GroupId": "sg-peer"}),
        rule("ref-only", ReferencedGroupInfo={"GroupId": "sg-peer"}),
        rule("narrow", CidrIpv4="10.1.1.0/24"),
        rule("resolved", PrefixListId="pl-resolved", Description="Application entries"),
        rule("missing", PrefixListId="pl-missing"),
        rule("missing-all", PrefixListId="pl-missing", protocol="-1", ports=None),
    ]
    data = {
        VPCS: [
            {
                "VpcId": "vpc-one",
                "CidrBlock": "10.1.0.0/16",
                "CidrBlockAssociationSet": [{"CidrBlock": "172.16.0.0/16"}],
            }
        ],
        GROUPS: {"resources": [group("sg-app")]},
        RULES: rules,
        PREFIXES: [
            {"PrefixListId": "pl-resolved", "Entries": [{"Cidr": "10.0.0.0/8"}]},
            {"PrefixListId": "pl-missing", "EntriesStatus": "access_denied"},
        ],
        ENIS: [eni("app", "sg-app", Attachment={"InstanceId": "i-app"})],
    }
    rows = reviewed("security_group_ingress", data)["rows"]
    broad = {row["values"]["rule"]: row for row in rows if row["kind"] == "broad_ingress"}
    assert set(broad) == {
        "sgr-supernet",
        "sgr-secondary",
        "sgr-world-v6",
        "sgr-all-ports",
        "sgr-all-protocols",
        "sgr-resolved",
        "sgr-missing-all",
    }
    assert [key for key, row in broad.items() if row["values"]["whole_vpc_all_traffic"]] == [
        "sgr-secondary"
    ]
    assert broad["sgr-resolved"]["values"]["description"] == "Application entries"
    assert (PREFIXES, EAST) in broad["sgr-resolved"]["evidence_keys"]
    assert {row["values"]["rule"] for row in rows if row["kind"] == "prefix_not_evaluated"} == {
        "sgr-missing",
        "sgr-missing-all",
    }
    attached = [row for row in rows if row["kind"] == "security_group_attachment"]
    assert [(row["values"]["interface"], row["values"]["resource"]) for row in attached] == [
        ("eni-app", "i-app")
    ]
    assert (ENIS, EAST) in attached[0]["evidence_keys"]
    assert reviewed("security_group_ingress", data | {RULES: rules[::-1]})["rows"] == rows
    assert not reviewed("security_group_ingress", data, region_filter=WEST)["rows"]
    assert not reviewed("security_group_ingress", data, vpc_filter="vpc-other")["rows"]


def test_egress_is_classified_per_group_including_empty_and_unavailable_rules():
    ids = ("world", "world6", "ports", "range", "narrow", "empty", "unresolved")
    data = {
        GROUPS: {"resources": [group(f"sg-{name}") for name in ids]},
        VPCS: [{"VpcId": "vpc-one", "CidrBlock": "10.1.0.0/16"}],
        ENIS: [eni("app", "sg-world", RequesterId="i-app")],
        RULES: [
            rule("world", "sg-world", "-1", ports=None, egress=True, CidrIpv4="0.0.0.0/0"),
            rule("world6", "sg-world6", "-1", ports=None, egress=True, CidrIpv6="::/0"),
            rule("ports", "sg-ports", ports=(0, 65535), egress=True, CidrIpv4="10.1.1.0/24"),
            rule("range", "sg-range", egress=True, CidrIpv4="10.0.0.0/8"),
            rule("narrow", "sg-narrow", egress=True, CidrIpv4="10.1.1.0/24"),
            rule("unresolved", "sg-unresolved", egress=True, PrefixListId="pl-missing"),
        ],
    }
    rows = reviewed("security_group_egress", data)["rows"]
    assert {
        row["values"]["group"]: row["values"]["classification"]
        for row in rows
        if row["kind"] == "security_group_egress"
    } == dict(
        zip(
            (f"sg-{name}" for name in ids),
            (
                "unrestricted",
                "unrestricted",
                "broad",
                "broad",
                "restricted",
                "restricted",
                "unknown",
            ),
            strict=True,
        )
    )
    assert any(
        row["kind"] == "security_group_attachment" and row["values"]["resource"] == "i-app"
        for row in rows
    )
    missing = reviewed("security_group_egress", data | {RULES: CollectionStatus.access_denied})
    assert {
        row["values"]["classification"]
        for row in missing["rows"]
        if row["kind"] == "security_group_egress"
    } == {"unknown"}


def test_hygiene_uses_route_tiers_and_never_treats_groupless_enis_as_groups():
    data = {
        GROUPS: {
            "resources": [
                group("sg-app"),
                group("sg-unused"),
                group("sg-default", name="default"),
                group("sg-used-default", name="default"),
                group("sg-empty-default", name="default"),
            ]
        },
        ENIS: [
            eni("app", "sg-app", "sg-used-default", Attachment={"InstanceId": "i-public"}),
            eni("db", "sg-app", subnet="subnet-isolated", RequesterId="i-db"),
            eni("nat", InterfaceType="nat_gateway"),
            eni("gwlb", InterfaceType="gateway_load_balancer"),
            eni("gwlbe", InterfaceType="gateway_load_balancer_endpoint"),
            eni("tgw", InterfaceType="transit_gateway"),
            eni("nlb", InterfaceType="network_load_balancer"),
        ],
        RULES: [
            rule("blank", "sg-default", CidrIpv4="10.1.0.0/16", Description="  "),
            rule("absent", "sg-app", CidrIpv4="10.1.0.0/16", egress=True),
            rule("documented", "sg-app", CidrIpv4="10.1.0.0/16", Description="application"),
        ],
        SUBNETS: [
            {"SubnetId": "subnet-public", "Name": "isolated", "VpcId": "vpc-one"},
            {"SubnetId": "subnet-isolated", "Name": "public", "VpcId": "vpc-one"},
        ],
        ROUTES: [
            table("rtb-main", "vpc-one", None),
            table(
                "rtb-public", "vpc-one", "subnet-public", route("0.0.0.0/0", GatewayId="igw-one")
            ),
        ],
        IGWS: [
            {
                "InternetGatewayId": "igw-one",
                "Attachments": [{"VpcId": "vpc-one", "State": "available"}],
            }
        ],
    }
    rows = reviewed("security_group_hygiene", data)["rows"]
    assert {
        row["values"]["group"] for row in rows if row["kind"] == "unattached_security_group"
    } == {"sg-unused", "sg-default", "sg-empty-default"}
    assert {
        row["values"]["group"]
        for row in rows
        if row["kind"] == "default_security_group_in_use_or_with_rules"
    } == {"sg-default", "sg-used-default"}
    assert {
        row["values"]["rule"]
        for row in rows
        if row["kind"] == "security_group_rule_without_description"
    } == {"sgr-absent", "sgr-blank"}
    (shared,) = [row for row in rows if row["kind"] == "security_group_cross_tier"]
    assert shared["values"]["group"] == "sg-app"
    assert set(shared["values"]["tiers"]) == {"public", "isolated"}
    assert {(ENIS, EAST), (SUBNETS, EAST), (ROUTES, EAST), (IGWS, EAST)} <= set(
        shared["evidence_keys"]
    )
    unknown_eni = eni("unknown")
    del unknown_eni["Groups"]
    assert not any(
        row["kind"] == "unattached_security_group"
        for row in reviewed("security_group_hygiene", data | {ENIS: [unknown_eni]})["rows"]
    )
