"""Network paths are calculated from saved regional evidence, not from traffic."""

from datetime import UTC, datetime

import pytest

from drystone.core.evidence import EvidenceEntry
from drystone.facts.network_paths import network_path

REGION = "eu-west-1"
ENIS = "ec2/network_interfaces"
GROUPS = "ec2/security_group_rules"
ACLS = "ec2/network_acls"
ROUTES = "ec2/route_tables"


def entry(key, rows, region=REGION):
    return EvidenceEntry(
        key=key,
        region=region,
        status="collected" if rows is not None else "access_denied",
        data=rows,
        api_calls=("ec2:DescribeVpcs",),
        collected_at=datetime(2025, 1, 1, tzinfo=UTC),
        **({"error_code": "AccessDenied", "error_message": "denied"} if rows is None else {}),
    )


def eni(name, ip, subnet, groups, **fields):
    return {
        "NetworkInterfaceId": f"eni-{name}",
        "VpcId": "vpc-one",
        "SubnetId": subnet,
        "PrivateIpAddress": ip,
        "Groups": [{"GroupId": group} for group in groups],
        "InterfaceType": "interface",
        **fields,
    }


def group(name, group_id, egress, start, end, **peer):
    return {
        "SecurityGroupRuleId": name,
        "GroupId": group_id,
        "IsEgress": egress,
        "IpProtocol": "tcp" if egress else "6",
        "FromPort": start,
        "ToPort": end,
        **peer,
    }


def acl_rule(number, egress, start=0, end=65535, *, action="allow", ipv6=False):
    return {
        "RuleNumber": number,
        "Protocol": "6",
        "RuleAction": action,
        "Egress": egress,
        "PortRange": {"From": start, "To": end},
        **({"Ipv6CidrBlock": "::/0"} if ipv6 else {"CidrBlock": "0.0.0.0/0"}),
    }


def fixture(*, same_subnet=False, ipv6=False):
    dst_subnet = "subnet-a" if same_subnet else "subnet-b"
    interfaces = [
        eni("aaa", "10.0.1.1", "subnet-a", ["sg-unused", "sg-a"], Attachment={"InstanceId": "i-a"}),
        eni("bbb", "10.0.2.1", dst_subnet, ["sg-b"], Attachment={"InstanceId": "i-b"}),
    ]
    if ipv6:
        for iface, ip in zip(interfaces, ("fd00::1", "fd00::2"), strict=True):
            del iface["PrivateIpAddress"]
            iface["Ipv6Addresses"] = [{"Ipv6Address": ip}]
    return {
        ENIS: interfaces,
        GROUPS: [
            group("sgr-out", "sg-a", True, 80, 90, ReferencedGroupInfo={"GroupId": "sg-b"}),
            group("sgr-in", "sg-b", False, 85, 95, ReferencedGroupInfo={"GroupId": "sg-a"}),
        ],
        ACLS: [
            {
                "NetworkAclId": f"acl-{name}",
                "VpcId": "vpc-one",
                "Associations": [{"SubnetId": subnet}],
                "Entries": [acl_rule(100, False, ipv6=ipv6), acl_rule(100, True, ipv6=ipv6)],
            }
            for name, subnet in (("a", "subnet-a"), ("b", "subnet-b"))
        ],
        ROUTES: [
            {
                "RouteTableId": "rtb-main",
                "VpcId": "vpc-one",
                "Associations": [{"Main": True}],
                "Routes": [
                    {
                        **(
                            {"DestinationIpv6CidrBlock": "fd00::/64"}
                            if ipv6
                            else {"DestinationCidrBlock": "10.0.0.0/16"}
                        ),
                        "GatewayId": "local",
                        "State": "active",
                    }
                ],
            }
        ],
    }


def evaluate(rows, source="i-a", destination="i-b", **query):
    return network_path(
        [entry(key, values) for key, values in rows.items()], source, destination, **query
    )


@pytest.mark.parametrize("options", [{}, {"same_subnet": True}, {"ipv6": True}])
def test_union_of_groups_then_intersection_of_layers(options):
    result = evaluate(fixture(**options))
    assert result["verdict"] == "reachable"
    assert result["allowed"] == [{"protocol": "tcp", "ports": [[85, 90]]}]
    path = result["paths"][0]
    assert len(path["decisions"]) == 5
    assert any("sgr-out" in str(row) and row["evidence_key"] == GROUPS for row in path["decisions"])
    assert result["basis"] == "Calculated from saved rules, not tested with traffic."


def test_allow_all_acl_rule_shadows_later_deny_for_requested_port():
    rows = fixture()
    allow_all = acl_rule(100, False)
    allow_all["Protocol"] = "-1"
    del allow_all["PortRange"]
    rows[ACLS][1]["Entries"] = [
        allow_all,
        acl_rule(110, False, 88, 88, action="deny"),
        acl_rule(120, True),
    ]

    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    (decision,) = (
        row for row in result["paths"][0]["decisions"] if row["layer"] == "destination_acl"
    )
    assert decision["decision"] == "allow"
    assert {(rule["rule"], rule["action"]) for rule in decision["rules"]} == {
        (100, "allow"),
        (120, "allow"),
    }


def test_rule_order_and_return_traffic_and_all_blockers():
    rows = fixture()
    rows[ACLS][1]["Entries"][:0] = [
        acl_rule(50, True, 1024, 1024, action="deny"),
        acl_rule(110, False, action="deny"),
    ]
    assert evaluate(rows, protocol="tcp", port=88)["verdict"] == "reachable"
    rows[ACLS][1]["Entries"].append(acl_rule(20, False, 88, 88, action="deny"))
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "unreachable"
    assert "acl-b" in str(result) and "20" in str(result)
    rows[ACLS][0]["Entries"] = [acl_rule(10, False, 1024, action="deny"), acl_rule(100, True)]
    result = evaluate(rows, protocol="tcp", port=88)
    assert sum(row["decision"] == "block" for row in result["paths"][0]["decisions"]) == 2


def test_longest_prefix_and_out_of_scope_routes():
    rows = fixture()
    override = {
        "DestinationCidrBlock": "10.0.2.0/24",
        "TransitGatewayId": "tgw-one",
        "State": "active",
    }
    rows[ROUTES][0]["Routes"].append(override)
    result = evaluate(rows)
    assert result["verdict"] == "unknown"
    assert result["visibility_limits"] == ["missing_evidence"]
    override["State"] = "blackhole"
    assert evaluate(rows)["verdict"] == "unreachable"
    override["VpcPeeringConnectionId"] = override.pop("TransitGatewayId")
    override["State"] = "active"
    rows["ec2/vpc_peering_connections"] = []
    assert evaluate(rows)["verdict"] == "unreachable"


def test_missing_layer_and_prefix_list_and_cross_vpc_limits():
    rows = fixture()
    rows[GROUPS][0].pop("ReferencedGroupInfo")
    rows[GROUPS][0]["PrefixListId"] = "pl-example"
    result = evaluate(rows)
    assert result["verdict"] == "unknown"
    assert "prefix_list" in result["visibility_limits"]
    rows[GROUPS] = None
    assert evaluate(rows)["verdict"] == "unknown"
    rows[ENIS][1]["VpcId"] = "vpc-two"
    result = evaluate(rows)
    assert result["verdict"] == "unknown"
    assert result["visibility_limits"] == ["missing_evidence"]


def test_all_interfaces_are_evaluated_and_attribution_marks_description_inference():
    rows = fixture()
    rows[ENIS].extend(
        [
            eni("extra", "10.0.1.2", "subnet-a", ["sg-unused"], Attachment={"InstanceId": "i-a"}),
            eni(
                "lb",
                "10.0.2.5",
                "subnet-b",
                ["sg-b"],
                InterfaceType="load_balancer",
                Description="ELB app/test/abc",
            ),
        ]
    )
    result = evaluate(rows)
    assert result["verdict"] == "reachable"
    assert {path["source"] for path in result["paths"]} == {"eni-aaa", "eni-extra"}
    result = evaluate(
        rows,
        destination="arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/test/abc",
    )
    assert result["destination"]["interfaces"][0]["attribution"] == "inferred"
    assert (
        evaluate(rows, destination="eni-extra")["destination"]["interfaces"][0]["type"]
        == "interface"
    )


def test_unattributable_interface_resolves_by_id_without_an_invented_resource():
    rows = fixture()
    rows[ENIS].append(
        eni(
            "orphan",
            "10.0.2.5",
            "subnet-b",
            ["sg-b"],
            InterfaceType="interface",
            Description="RDSNetworkInterface",
        )
    )

    result = evaluate(rows, destination="eni-orphan", protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    assert result["destination"] == {
        "id": "eni-orphan",
        "service": "ec2",
        "region": REGION,
        "interfaces": [{"id": "eni-orphan", "type": "interface", "attribution": "unattributed"}],
    }
    assert evaluate(rows, destination="RDSNetworkInterface")["status"] == "unresolved"


def test_ephemeral_return_ports_must_intersect_across_both_acls():
    rows = fixture()
    rows[ACLS][0]["Entries"] = [acl_rule(100, True), acl_rule(100, False, 12000, 13000)]
    rows[ACLS][1]["Entries"] = [acl_rule(100, False), acl_rule(100, True, 13001, 14000)]
    result = evaluate(rows, protocol=6, port=88)
    assert result["verdict"] == "unreachable"
    blocked = [row for row in result["paths"][0]["decisions"] if row["decision"] == "block"]
    assert {row["layer"] for row in blocked} == {"source_acl", "destination_acl"}
    assert all(
        "no_common_return_port" in {rule["rule"] for rule in row["rules"]} for row in blocked
    )
    rows[ACLS][1]["Entries"][1]["PortRange"]["From"] = 13000
    assert evaluate(rows, protocol=6, port=88)["verdict"] == "reachable"


def test_dual_stack_evaluates_both_families_once_per_decision_layer():
    rows = fixture(same_subnet=True)
    for row, address in zip(rows[ENIS], ("fd00::1", "fd00::2"), strict=True):
        row["Ipv6Address"] = address
    rows[GROUPS][0].pop("ReferencedGroupInfo")
    rows[GROUPS][0]["CidrIpv6"] = "::/0"
    result = evaluate(rows, protocol="tcp", port=88)
    assert result["verdict"] == "reachable"
    (path,) = result["paths"]
    assert len(path["decisions"]) == 5
    assert path["address_pairs"] == [
        {"addresses": ["10.0.1.1", "10.0.2.1"], "allowed": []},
        {
            "addresses": ["fd00::1", "fd00::2"],
            "allowed": [{"protocol": "tcp", "ports": [[88, 88]]}],
        },
    ]


def test_requester_takes_precedence_over_description_and_infers_lambda_from_config():
    rows = fixture()
    rows[ENIS][0].pop("Attachment")
    rows[ENIS][0].update(RequesterId="i-source", Description="ELB app/test/abc")
    assert (
        evaluate(rows, source="i-source")["source"]["interfaces"][0]["attribution"] == "requester"
    )
    assert evaluate(rows, source="app/test/abc")["status"] == "unresolved"
    rows[ENIS][0].update(
        InterfaceType="lambda", RequesterId="amazon-lambda", Description="AWS Lambda VPC ENI"
    )
    rows["lambda/network_configurations"] = [
        {
            "FunctionName": "test-function",
            "VpcConfig": {
                "VpcId": "vpc-one",
                "SubnetIds": ["subnet-a"],
                "SecurityGroupIds": ["sg-a", "sg-unused"],
            },
        }
    ]
    result = evaluate(rows, source="test-function")
    assert result["verdict"] == "reachable"
    assert result["source"]["interfaces"][0]["attribution"] == "inferred"
    ingress = evaluate(rows, source="internet")
    assert (ingress["verdict"], ingress["visibility_limits"]) == ("unreachable", [])


@pytest.mark.parametrize(
    ("key", "data", "selector", "region"),
    [
        (
            "s3/bucket_policies",
            [{"bucket": "example-bucket", "status": "unreadable"}],
            "arn:aws:s3:::example-bucket",
            "global",
        ),
        (
            "dynamodb/resource_policies",
            {"arn:aws:dynamodb:eu-west-1:123456789012:table/example-table": {"status": "absent"}},
            "example-table",
            REGION,
        ),
    ],
)
def test_policy_governed_resources_have_no_reachability_verdict(key, data, selector, region):
    result = network_path([entry(key, data, region)], selector, "eni-bbb")
    assert result["status"] == "no_vpc"
    assert result["verdict"] is None
    assert result["evidence_keys"] == [{"key": key, "region": region}]
