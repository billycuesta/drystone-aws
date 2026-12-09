"""Saved listener exposure requires both legs on a configured forwarding path."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.facts.test_exposure import exposure_fixture, fact
from tests.facts.test_network_paths import ACLS, ENIS, GROUPS, ROUTES, acl_rule, fixture, group

V2 = "elbv2/load_balancers"
CLASSIC = "elb/load_balancers"
ARN = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/abc"


def load_balancer_fixture(*, nlb=False, scheme="internet-facing"):
    rows = exposure_fixture()
    private = fixture()
    rows[ENIS] = private[ENIS]
    lb, target = rows[ENIS]
    del lb["Attachment"]
    lb.update(
        Description="ELB net/web/abc" if nlb else "ELB app/web/abc", Groups=[{"GroupId": "sg-a"}]
    )
    if nlb:
        lb.update(InterfaceType="network_load_balancer", Groups=[])
    target_id = target["Attachment"]["InstanceId"]
    rows[GROUPS] = [
        group("sgr-front", "sg-a", False, 443, 443, CidrIpv4="0.0.0.0/0"),
        group("sgr-back", "sg-a", True, 8080, 8080, ReferencedGroupInfo={"GroupId": "sg-b"}),
        group(
            "sgr-target",
            "sg-b",
            False,
            8080,
            8080,
            **(
                {"CidrIpv4": "10.0.1.1/32"} if nlb else {"ReferencedGroupInfo": {"GroupId": "sg-a"}}
            ),
        ),
    ]
    rows[ROUTES][0]["Routes"].extend(private[ROUTES][0]["Routes"])
    rows["ec2/network_acls"] = private["ec2/network_acls"]
    listener = {
        "ListenerArn": "listener-web",
        "Port": 443,
        "Protocol": "TLS" if nlb else "HTTPS",
        "SslPolicy": "new-sounding-policy",
        "PolicyStatus": "collected",
        "Policy": [
            {
                "Name": "new-sounding-policy",
                "SslProtocols": ["TLSv1.2", "TLSv1"],
                "Ciphers": [{"Name": "example-cipher"}],
            }
        ],
        "DefaultActions": [{"Type": "forward", "TargetGroupArn": "target-group"}],
        "RulesStatus": "collected",
        "Rules": [],
    }
    rows[V2] = [
        {
            "LoadBalancerArn": ARN.replace("app/", "net/") if nlb else ARN,
            "Type": "network" if nlb else "application",
            "Scheme": scheme,
            "VpcId": "vpc-one",
            "DNSName": "web.example.test",
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
            "SecurityGroups": [] if nlb else ["sg-a"],
            "ListenersStatus": "collected",
            "Listeners": [listener],
            "TargetGroupsStatus": "collected",
            "TargetGroups": [
                {
                    "TargetGroupArn": "target-group",
                    "TargetType": "instance",
                    "Protocol": "TCP" if nlb else "HTTP",
                    "VpcId": "vpc-one",
                    "Port": 80,
                    "TargetsStatus": "collected",
                    "Targets": [{"Target": {"Id": target_id, "Port": 8080}}],
                }
            ],
        }
    ]
    rows[CLASSIC] = []
    return rows


def balancer(rows, item="2.4"):
    return next(row["values"] for row in fact(item, rows)["rows"] if row["kind"] == "load_balancer")


@pytest.mark.parametrize("nlb", [False, True])
def test_two_legs_use_listener_and_registered_target_port(nlb):
    rows = load_balancer_fixture(nlb=nlb)
    assert balancer(rows, "2.1")["public"] is True
    result = balancer(rows)
    assert result["allowed"] == {"tcp": ((443, 443),)}
    (listener,) = result["listeners"]
    (target,) = listener["targets"]
    assert target["id"] == "i-b" and target["port"] == 8080
    assert listener["verdict"] == target["verdict"] == "reachable"
    assert target["effective"] is True
    if nlb:
        assert "security_groups_not_applicable" in str(listener["paths"])
    rows[GROUPS].pop()
    (listener,) = balancer(rows)["listeners"]
    assert listener["verdict"] == "reachable"
    assert listener["targets"][0]["verdict"] == "unreachable"
    assert listener["targets"][0]["effective"] is False


def test_internal_and_policy_contents_not_name():
    rows = load_balancer_fixture(scheme="internal")
    assert balancer(rows, "2.1")["public"] is False
    assert balancer(rows)["allowed"] == {}
    (tls,) = fact("2.11", rows)["rows"]
    assert tls["values"]["status"] == "obsolete"
    assert tls["values"]["ciphers"] == ("example-cipher",)
    policy = rows[V2][0]["Listeners"][0]["Policy"][0]
    policy["SslProtocols"] = ["TLSv1.3", "TLSv1.2"]
    assert fact("2.11", rows)["rows"][0]["values"]["status"] == "modern"
    del policy["SslProtocols"]
    assert fact("2.11", rows)["rows"][0]["values"]["status"] == "unknown"


def test_classic_listener_and_policy_reference_use_saved_config():
    rows = load_balancer_fixture()
    rows[V2] = []
    rows[ENIS][0]["Description"] = "ELB classic"
    rows[CLASSIC] = [
        {
            "LoadBalancerName": "classic",
            "Scheme": "internet-facing",
            "VPCId": "vpc-one",
            "Subnets": ["subnet-a"],
            "SecurityGroups": ["sg-a"],
            "Instances": [{"InstanceId": "i-b"}],
            "ListenerDescriptions": [
                {
                    "Listener": {
                        "Protocol": "SSL",
                        "LoadBalancerPort": 443,
                        "InstanceProtocol": "TCP",
                        "InstancePort": 8080,
                        "SSLCertificateId": "arn:classic",
                    },
                    "PolicyNames": ["policy"],
                }
            ],
            "PoliciesStatus": "collected",
            "Policies": [
                {
                    "PolicyName": "policy",
                    "PolicyTypeName": "SSLNegotiationPolicyType",
                    "PolicyAttributeDescriptions": [
                        {
                            "AttributeName": "Reference-Security-Policy",
                            "AttributeValue": "ELBSample-Example",
                        }
                    ],
                    "ReferenceStatus": "collected",
                    "Reference": [
                        {
                            "PolicyName": "ELBSample-Example",
                            "PolicyTypeName": "SSLNegotiationPolicyType",
                            "PolicyAttributeDescriptions": [
                                {"AttributeName": "Protocol-SSLv3", "AttributeValue": "true"},
                                {"AttributeName": "Protocol-TLSv1.1", "AttributeValue": "false"},
                                {"AttributeName": "Example-Cipher", "AttributeValue": "true"},
                                {
                                    "AttributeName": "Server-Defined-Cipher-Order",
                                    "AttributeValue": "true",
                                },
                            ],
                        }
                    ],
                }
            ],
        }
    ]
    (listener,) = balancer(rows)["listeners"]
    assert listener["id"] == "SSL:443" and listener["targets"][0]["effective"]
    (result,) = fact("2.11", rows)["rows"]
    assert result["values"]["obsolete"] == ("SSLv3",)
    assert result["values"]["ciphers"] == ("Example-Cipher",)
    assert result["values"]["certificates"] == ("arn:classic",)


@pytest.mark.parametrize("blocker", ["route", "acl"])
def test_entry_leg_block_does_not_make_backend_effective(blocker):
    rows = load_balancer_fixture()
    if blocker == "route":
        rows[ROUTES][0]["Routes"].pop(0)
    else:
        rows[ACLS][0]["Entries"].insert(0, acl_rule(10, False, 443, 443, action="deny"))
    (listener,) = balancer(rows)["listeners"]
    assert listener["verdict"] == "unreachable"
    assert listener["targets"][0]["verdict"] == "reachable"
    assert not listener["targets"][0]["effective"]


def test_forwarding_never_inferred_from_unrelated_target_groups_and_can_use_ip_targets():
    rows = load_balancer_fixture()
    lb = rows[V2][0]
    (listener,) = lb["Listeners"]
    listener["DefaultActions"] = [{"Type": "redirect"}]
    assert balancer(rows)["listeners"][0]["outcome"] == "targets_not_reachable"
    listener["Rules"] = [
        {
            "Actions": [
                {
                    "Type": "forward",
                    "ForwardConfig": {
                        "TargetGroups": [
                            {"TargetGroupArn": "unrelated", "Weight": 0},
                            {"TargetGroupArn": "target-group", "Weight": 1},
                        ]
                    },
                }
            ]
        }
    ]
    group = lb["TargetGroups"][0]
    group.update(TargetType="ip", Targets=[{"Target": {"Id": "10.0.2.1", "Port": 8080}}])
    result = balancer(rows)["listeners"][0]
    (target,) = result["targets"]
    assert target["id"] == "10.0.2.1" and target["effective"] and not result["target_gap"]
    del group["Targets"]
    group["TargetsStatus"] = "access_denied"
    assert balancer(rows)["listeners"][0]["outcome"] == "targets_unknown"


@given(st.sets(st.integers(min_value=0, max_value=2)), st.booleans())
def test_removing_an_allow_or_listener_never_adds_effective_targets(removed, drop_listener):
    rows = load_balancer_fixture()

    def effective():
        return {
            (listener["port"], target["id"], target["port"])
            for listener in balancer(rows)["listeners"]
            for target in listener["targets"]
            if target["effective"]
        }

    before = effective()
    assert before == {(443, "i-b", 8080)}
    rows[GROUPS] = [rule for index, rule in enumerate(rows[GROUPS]) if index not in removed]
    if drop_listener:
        rows[V2][0]["Listeners"] = []
    assert effective() <= before
    if removed or drop_listener:
        assert not effective()
