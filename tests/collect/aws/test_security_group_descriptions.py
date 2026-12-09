"""Security group rule descriptions are preserved in saved rule evidence."""

import boto3
from botocore.awsrequest import AWSResponse

from drystone.collect.aws.network_path_evidence import NetworkPathEvidenceCollector
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_network_path_evidence import ec2_page
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, Body, FixedSession


def test_description_is_projected_into_evidence_and_raw_archive(tmp_path):
    description = "Allow the application tier"
    rule = (
        "<item><securityGroupRuleId>sgr-one</securityGroupRuleId><groupId>sg-app</groupId>"
        "<isEgress>false</isEgress><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort>"
        "<toPort>443</toPort><cidrIpv4>10.0.0.0/16</cidrIpv4>"
        f"<description>{description}</description></item>"
    )
    members = {
        "DescribeSecurityGroupRules": ("securityGroupRuleSet", rule),
        "DescribeManagedPrefixLists": ("prefixListSet", ""),
        "DescribeNetworkAcls": ("networkAclSet", ""),
        "DescribeNetworkInterfaces": ("networkInterfaceSet", ""),
    }

    def respond(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        return AWSResponse(
            request.url, 200, {}, Body(ec2_page(operation, *members[operation]).encode())
        )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    ec2 = session.client("ec2", region_name=EAST)
    ec2.meta.events.register("before-send", respond)
    lamb = session.client("lambda", region_name=EAST)
    lamb.meta.events.register(
        "before-send",
        lambda request, **_: AWSResponse(request.url, 200, {}, Body(b'{"Functions":[]}')),
    )
    context = CollectionContext(
        FixedSession({("ec2", EAST): ec2, ("lambda", EAST): lamb}), ACCOUNT, regions=(EAST,)
    )
    result = take_snapshot(tmp_path, context, collectors=[NetworkPathEvidenceCollector()])
    root = tmp_path / "snapshots" / result.name
    expected = {
        "SecurityGroupRuleId": "sgr-one",
        "GroupId": "sg-app",
        "IsEgress": False,
        "IpProtocol": "tcp",
        "FromPort": 443,
        "ToPort": 443,
        "CidrIpv4": "10.0.0.0/16",
        "Description": description,
    }
    assert _saved(root, "ec2/security_group_rules")["data"] == [expected]
    page = _archive(root, "ec2", "DescribeSecurityGroupRules")[0]
    assert page["response"]["SecurityGroupRules"] == [expected]
