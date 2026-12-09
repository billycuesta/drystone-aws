"""Read paginated network path evidence through botocore and inspect raw archives."""

import json
from functools import partial
from urllib.parse import parse_qs

import boto3
import pytest
from botocore.awsrequest import AWSResponse

from drystone.collect.aws.network_path_evidence import NetworkPathEvidenceCollector
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, Body, FixedSession

MARKER = "DO_NOT_PERSIST_SENTINEL"


def ec2_page(operation, member, body, next_token=None):
    token = f"<nextToken>{next_token}</nextToken>" if next_token else ""
    return f"<{operation}Response><{member}>{body}</{member}>{token}</{operation}Response>"


def test_path_evidence_pages_are_projected_and_failed_pages_are_gaps(tmp_path):
    rule = (
        "<item><securityGroupRuleId>sgr-one</securityGroupRuleId><groupId>sg-a</groupId>"
        "<isEgress>true</isEgress><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort>"
        "<toPort>443</toPort><cidrIpv6>::/0</cidrIpv6><prefixListId>pl-1</prefixListId>"
        "<referencedGroupInfo><groupId>sg-b</groupId></referencedGroupInfo>"
        "<description>rule-description</description></item>"
    )
    acl = (
        "<item><networkAclId>acl-first</networkAclId><vpcId>vpc-a</vpcId>"
        "<associationSet><item><subnetId>subnet-a</subnetId></item></associationSet>"
        "<entrySet><item><ruleNumber>100</ruleNumber><egress>false</egress><protocol>6</protocol>"
        "<ruleAction>deny</ruleAction><cidrBlock>0.0.0.0/0</cidrBlock>"
        "<portRange><from>80</from><to>80</to></portRange></item></entrySet></item>"
    )
    iface = (
        "<item><networkInterfaceId>eni-one</networkInterfaceId><vpcId>vpc-a</vpcId>"
        "<privateIpAddress>10.0.1.1</privateIpAddress><interfaceType>interface</interfaceType>"
        "<attachment><instanceId>i-a</instanceId></attachment><requesterId>owner</requesterId>"
        "<groupSet><item><groupId>sg-a</groupId></item></groupSet>"
        "<association><publicIp>192.0.2.1</publicIp></association>"
        f"<tagSet><item><key>secret</key><value>{MARKER}</value></item></tagSet></item>"
    )
    denied = (
        "<Response><Errors><Error><Code>UnauthorizedOperation</Code>"
        f"<Message>{MARKER}</Message></Error></Errors></Response>"
    )
    function = {"FunctionName": "function", "Environment": {"Variables": {"PRIVATE": MARKER}}}
    replies = {
        "DescribeManagedPrefixLists": [
            (200, ec2_page("DescribeManagedPrefixLists", "prefixListSet", ""))
        ],
        "DescribeSecurityGroupRules": [
            (200, ec2_page("DescribeSecurityGroupRules", "securityGroupRuleSet", rule, "sg-next")),
            (
                200,
                ec2_page(
                    "DescribeSecurityGroupRules",
                    "securityGroupRuleSet",
                    rule.replace("sgr-one", "sgr-two"),
                ),
            ),
        ],
        "DescribeNetworkAcls": [
            (200, ec2_page("DescribeNetworkAcls", "networkAclSet", acl, "acl-next")),
            (403, denied),
        ],
        "DescribeNetworkInterfaces": [
            (200, ec2_page("DescribeNetworkInterfaces", "networkInterfaceSet", iface))
        ],
        "ListFunctions": [
            (200, json.dumps({"Functions": [function], "NextMarker": "fn-next"})),
            (200, '{"Functions":[]}'),
        ],
    }
    requests = {}

    def respond(service, request, event_name, **kwargs):
        operation = event_name.rsplit(".", 1)[-1]
        if service == "ec2":
            params = parse_qs(request.body)
            assert params["Action"] == [operation]
        else:
            params = parse_qs(request.url.partition("?")[2])
        requests.setdefault(operation, []).append(params)
        status, response = replies[operation].pop(0)
        return AWSResponse(
            request.url, status, {"x-amzn-requestid": MARKER}, Body(response.encode())
        )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for service in ("ec2", "lambda"):
        client = clients[service, EAST] = session.client(service, region_name=EAST)
        client.meta.events.register("before-send", partial(respond, service))
    context = CollectionContext(FixedSession(clients), ACCOUNT, regions=(EAST,))
    result = take_snapshot(tmp_path, context, collectors=[NetworkPathEvidenceCollector()])
    root = tmp_path / "snapshots" / result.name

    assert not any(replies.values())
    assert requests["DescribeSecurityGroupRules"][1]["NextToken"] == ["sg-next"]
    assert requests["DescribeNetworkAcls"][1]["NextToken"] == ["acl-next"]
    assert requests["DescribeNetworkInterfaces"][0]["IncludeManagedResources"] == ["true"]
    assert requests["ListFunctions"][1]["Marker"] == ["fn-next"]
    rules = _saved(root, "ec2/security_group_rules")["data"]
    assert {rule["SecurityGroupRuleId"] for rule in rules} == {"sgr-one", "sgr-two"}
    assert rules[0]["ReferencedGroupInfo"] == {"GroupId": "sg-b"}
    rule_pages = _archive(root, "ec2", "DescribeSecurityGroupRules")
    assert (
        [row["Description"] for row in rules]
        == [page["response"]["SecurityGroupRules"][0]["Description"] for page in rule_pages]
        == ["rule-description", "rule-description"]
    )
    gap = _saved(root, "ec2/network_acls")
    assert gap["status"] == "access_denied" and gap["data"] is None
    eni = _saved(root, "ec2/network_interfaces")["data"][0]
    assert eni["Attachment"] == {"InstanceId": "i-a"} and eni["Association"] == {
        "PublicIp": "192.0.2.1"
    }
    assert _saved(root, "lambda/network_configurations")["data"] == [{"FunctionName": "function"}]
    for operation in replies:
        pages = _archive(root, "lambda" if operation == "ListFunctions" else "ec2", operation)
        assert len(pages) == len(requests[operation])
        assert MARKER not in json.dumps(pages)
    pages = _archive(root, "ec2", "DescribeNetworkAcls")
    assert pages[0]["response"]["NetworkAcls"][0]["Entries"][0]["RuleNumber"] == 100
    assert pages[1]["status"] == "error" and pages[1]["response"] is None


@pytest.mark.parametrize("fail_listing", [False, True])
def test_prefix_list_pages_are_allowlisted_and_entry_failures_are_isolated(tmp_path, fail_listing):
    describe, get = "DescribeManagedPrefixLists", "GetManagedPrefixListEntries"

    def pl(list_id, owner, name):
        return (
            f"<item><prefixListId>{list_id}</prefixListId><ownerId>{owner}</ownerId>"
            f"<prefixListName>{name}</prefixListName><addressFamily>IPv4</addressFamily>"
            f"<stateMessage>{MARKER}</stateMessage></item>"
        )

    def cidr(value):
        return f"<item><cidr>{value}</cidr><description>{MARKER}</description></item>"

    denied = (
        "<Response><Errors><Error><Code>UnauthorizedOperation</Code>"
        f"<Message>{MARKER}</Message></Error></Errors></Response>"
    )
    desc_pages = [
        (
            200,
            ec2_page(
                describe,
                "prefixListSet",
                pl("pl-aws", "AWS", f"com.amazonaws.{EAST}.s3"),
                "lists-next",
            ),
        ),
        (403, denied)
        if fail_listing
        else (
            200,
            ec2_page(
                describe,
                "prefixListSet",
                pl("pl-good", ACCOUNT, "good") + pl("pl-bad", ACCOUNT, "bad"),
            ),
        ),
    ]
    entry_pages = (
        {}
        if fail_listing
        else {
            "pl-good": [
                (200, ec2_page(get, "entrySet", cidr("10.0.0.0/8"), "good-next")),
                (200, ec2_page(get, "entrySet", cidr("192.0.2.0/24"))),
            ],
            "pl-bad": [
                (200, ec2_page(get, "entrySet", cidr("10.0.0.0/8"), "bad-next")),
                (403, denied),
            ],
        }
    )
    requests = []

    def respond(request, event_name, **kwargs):
        operation = event_name.rsplit(".", 1)[-1]
        if operation in (describe, get):
            query = parse_qs(request.body)
            list_id = query.get("PrefixListId", [None])[0]
            requests.append((operation, list_id, query.get("NextToken", [None])[0]))
            status, response = (desc_pages if operation == describe else entry_pages[list_id]).pop(
                0
            )
        else:
            member = {
                "DescribeSecurityGroupRules": "securityGroupRuleSet",
                "DescribeNetworkAcls": "networkAclSet",
                "DescribeNetworkInterfaces": "networkInterfaceSet",
            }[operation]
            status, response = 200, ec2_page(operation, member, "")
        return AWSResponse(
            request.url, status, {"x-amzn-requestid": MARKER}, Body(response.encode())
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
    lists = _saved(root, "ec2/managed_prefix_lists")
    assert requests[:2] == [(describe, None, None), (describe, None, "lists-next")]
    assert not desc_pages and not any(entry_pages.values())
    assert MARKER not in json.dumps(_archive(root, "ec2", describe))
    if fail_listing:
        assert len(requests) == 2
        assert lists["status"] == "access_denied" and lists["data"] is None
        return
    assert {request[1:] for request in requests[2:]} == {
        ("pl-good", None),
        ("pl-good", "good-next"),
        ("pl-bad", None),
        ("pl-bad", "bad-next"),
    }
    saved = {row["PrefixListId"]: row for row in lists["data"]}
    assert saved["pl-aws"] == {
        "PrefixListId": "pl-aws",
        "OwnerId": "AWS",
        "PrefixListName": f"com.amazonaws.{EAST}.s3",
        "AddressFamily": "IPv4",
    }
    assert saved["pl-good"]["Entries"] == [{"Cidr": "10.0.0.0/8"}, {"Cidr": "192.0.2.0/24"}]
    assert "Entries" not in saved["pl-bad"]
    assert saved["pl-bad"]["EntriesStatus"] == "access_denied"
    pages = _archive(root, "ec2", get)
    assert len(pages) == 4 and MARKER not in json.dumps(pages)
    errors = [page for page in pages if page["status"] == "error"]
    assert [page["params"] for page in errors] == [
        {"PrefixListId": "pl-bad", "NextToken": "bad-next"}
    ]
    assert errors[0]["response"] is None
