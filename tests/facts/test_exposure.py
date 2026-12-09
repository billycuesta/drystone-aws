"""Internet exposure from saved evidence only."""

import pytest

from drystone.facts.exposure import ITEM_FACTS, exposure_fact
from tests.facts.test_network_paths import (
    ACLS,
    ENIS,
    GROUPS,
    REGION,
    ROUTES,
    acl_rule,
    eni,
    entry,
    group,
)


def exposure_fixture(*, routed=True, ipv6=False):
    peer = {"CidrIpv6": "::/0"} if ipv6 else {"CidrIpv4": "0.0.0.0/0"}
    interface = eni("public", "10.0.1.1", "subnet-a", ["sg-a"], Attachment={"InstanceId": "i-a"})
    subnet = {"SubnetId": "subnet-a", "VpcId": "vpc-one"}
    if ipv6:
        interface["Ipv6Addresses"] = [{"Ipv6Address": "2600:1f00::1"}]
        subnet["Ipv6CidrBlockAssociationSet"] = [
            {"Ipv6CidrBlock": "2600:1f00::/64", "Ipv6AddressAttribute": "public"}
        ]
    else:
        interface["Association"] = {"PublicIp": "198.51.100.10"}
    return {
        ENIS: [interface],
        GROUPS: [
            group("sgr-in", "sg-a", False, 22, 22, **peer),
            group("sgr-unused", "sg-unused", False, 3306, 3306, **peer),
        ],
        ACLS: [
            {
                "NetworkAclId": "acl-a",
                "VpcId": "vpc-one",
                "Associations": [{"SubnetId": "subnet-a"}],
                "Entries": [acl_rule(100, False, ipv6=ipv6), acl_rule(100, True, ipv6=ipv6)],
            }
        ],
        ROUTES: [
            {
                "RouteTableId": "rtb-main",
                "VpcId": "vpc-one",
                "Associations": [{"Main": True}],
                "Routes": [
                    {
                        **(
                            {"DestinationIpv6CidrBlock": "::/0"}
                            if ipv6
                            else {"DestinationCidrBlock": "0.0.0.0/0"}
                        ),
                        "GatewayId": "igw-a",
                        "State": "active",
                    }
                ]
                if routed
                else [],
            }
        ],
        "ec2/internet_gateways": [
            {
                "InternetGatewayId": "igw-a",
                "Attachments": [{"VpcId": "vpc-one", "State": "available"}],
            }
        ],
        "ec2/subnets": [subnet],
        "inventory/ec2_instances": {"count": 1, "resources": [{"InstanceId": "i-a"}]},
        "inventory/ec2_addresses": {"count": 0, "resources": []},
    }


def fact(item, rows, **kwargs):
    view = {(key, REGION): (entry(key, data), "saved") for key, data in rows.items()}
    return exposure_fact(ITEM_FACTS[item], view, regions=(REGION,), **kwargs)


@pytest.mark.parametrize("routed", [True, False])
@pytest.mark.parametrize("ipv6", [True, False])
def test_reachability_and_internet_controls(routed, ipv6):
    rows = exposure_fixture(routed=routed, ipv6=ipv6)
    for item in ("2.1", "2.4", "2.5"):
        resource = fact(item, rows)["rows"][0]
        assert resource["values"]["resource"] == "i-a"
        assert resource["values"]["exposure"] == ("effective" if routed else "apparent")
        assert resource["values"]["admin_ports"] == ((22,) if routed else ())
        assert (ENIS, REGION) in resource["evidence_keys"]
    open_group, unused_group = [
        row["values"] for row in fact("2.2", rows)["rows"] if row["kind"] == "open_group"
    ]
    assert open_group["selector"] == ("::/0" if ipv6 else "0.0.0.0/0")
    assert unused_group["attachments"] == 0
    assert bool(fact("2.3", rows)["rows"]) is routed
    assert not fact("2.4", rows, region_filter="us-west-2")["rows"]


def test_secondary_public_address_matches_elastic_ip_inventory():
    rows = exposure_fixture()
    del rows[ENIS][0]["Association"]
    rows[ENIS][0]["PrivateIpAddresses"] = [
        {"PrivateIpAddress": "10.0.1.2", "Association": {"PublicIp": "198.51.100.11"}}
    ]
    rows["inventory/ec2_addresses"] = {
        "count": 2,
        "resources": [
            {"AllocationId": "eipalloc-unbound", "PublicIp": "198.51.100.12"},
            {"AllocationId": "eipalloc-bound", "PublicIp": "198.51.100.11"},
        ],
    }
    (row,) = fact("2.1", rows)["rows"]
    (interface,) = row["values"]["interfaces"]
    assert row["values"]["exposure"] == "effective"
    assert interface["addresses"] == ("198.51.100.11",)
    assert interface["elastic_ips"] == ("eipalloc-bound",)
    assert ("inventory/ec2_addresses", REGION) in row["evidence_keys"]


def test_first_page_order_prioritizes_ports_before_identifier():
    rows = exposure_fixture()
    rows[ENIS][0]["Attachment"] = {"InstanceId": "i-z-ssh"}
    rows[ENIS].extend(
        [
            eni(
                "web",
                "10.0.1.3",
                "subnet-a",
                ["sg-web"],
                Association={"PublicIp": "198.51.100.13"},
                Attachment={"InstanceId": "i-a-web"},
            ),
            eni(
                "private",
                "10.0.1.4",
                "subnet-a",
                ["sg-a"],
                Attachment={"InstanceId": "i-a-private"},
            ),
        ]
    )
    rows[GROUPS].append(group("sgr-web", "sg-web", False, 443, 443, CidrIpv4="0.0.0.0/0"))
    assert [row["values"]["resource"] for row in fact("2.4", rows)["rows"]] == [
        "i-z-ssh",
        "i-a-web",
        "i-a-private",
    ]


def nat_and_compute_entry_points(interface_type="nat_gateway"):
    rows = exposure_fixture(routed=False)
    rows[ENIS].append(
        eni(
            "nat",
            "10.0.1.2",
            "subnet-a",
            [],
            InterfaceType=interface_type,
            Association={"PublicIp": "198.51.100.11"},
        )
    )
    return rows


@pytest.mark.parametrize("interface_type", ["nat_gateway", "natGateway"])
def test_nat_entry_point_is_edge_and_sorts_after_compute(interface_type):
    rows = nat_and_compute_entry_points(interface_type)
    for item in ("2.1", "2.4", "2.5"):
        values = [row["values"] for row in fact(item, rows)["rows"]]
        assert [(row["resource"], row["resource_kind"], row["exposure"]) for row in values] == [
            ("i-a", "compute", "apparent"),
            ("eni-nat", "edge", "apparent"),
        ]
        (interface,) = values[-1]["interfaces"]
        assert interface["verdict"] == "unreachable"
        assert interface["allowed"] == ()


def test_all_ports_and_priority():
    rows = exposure_fixture()
    rows[GROUPS].append(
        {
            "SecurityGroupRuleId": "sgr-all",
            "GroupId": "sg-all",
            "IsEgress": False,
            "IpProtocol": "-1",
            "CidrIpv4": "0.0.0.0/0",
        }
    )
    rows[ENIS].append(
        eni(
            "all",
            "10.0.1.2",
            "subnet-a",
            ["sg-all"],
            Association={"PublicIp": "198.51.100.11"},
            Attachment={"InstanceId": "i-z"},
        )
    )
    result = fact("2.5", rows)
    all_ports = next(row["values"] for row in result["rows"] if row["values"]["resource"] == "i-z")
    assert (
        all_ports["admin_ports"] == result["admin_ports"] == (22, 23, 445, 3389, 5900, 5985, 5986)
    )
    assert (
        all_ports["data_ports"]
        == result["data_ports"]
        == (1433, 1521, 2049, 3306, 5432, 5439, 6379, 9200, 9300, 11211, 27017)
    )
