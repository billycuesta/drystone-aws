"""Exercise inspection metadata collection on real botocore HTTP serializers."""

import json
from functools import partial

import boto3
from botocore.awsrequest import AWSResponse

from drystone.audit.raw import RawApiRecorder
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_network_path_evidence import MARKER
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession
from tests.facts.test_tables import NOW

NFW, DNS = "network-firewall", "route53resolver"
LIST, DESCRIBE, ASSOC = "ListFirewalls", "DescribeFirewall", "ListFirewallRuleGroupAssociations"
FIREWALLS, ASSOCIATIONS = f"{NFW}/firewalls", f"{DNS}/firewall_rule_group_associations"
ARN = f"arn:aws:network-firewall:{EAST}:{ACCOUNT}:firewall/test"
POLICY = f"arn:aws:network-firewall:{EAST}:{ACCOUNT}:firewall-policy/test"


def test_inspection_always_pages_and_archives_only_metadata(tmp_path):
    firewall = {
        "FirewallArn": ARN,
        "FirewallPolicyArn": POLICY,
        "VpcId": "vpc-a",
        "SubnetMappings": [{"SubnetId": "subnet-a"}],
    }
    association = {"VpcId": "vpc-a", "FirewallRuleGroupId": "group-a", "Status": "COMPLETE"}
    inaccessible = ARN + "-inaccessible"
    replies = {
        (EAST, LIST): [
            (
                200,
                {
                    "Firewalls": [{"FirewallArn": ARN, "FirewallName": MARKER}],
                    "NextToken": "more-fw",
                },
            ),
            (200, {"Firewalls": [{"FirewallArn": inaccessible}]}),
        ],
        (EAST, DESCRIBE): [
            (
                200,
                {
                    "Firewall": firewall
                    | {"Description": MARKER, "Tags": [{"Key": "Name", "Value": MARKER}]}
                },
            ),
            (403, {"__type": "AccessDeniedException", "message": MARKER}),
        ],
        (EAST, ASSOC): [
            (200, {"FirewallRuleGroupAssociations": [], "NextToken": "more-dns"}),
            (200, {"FirewallRuleGroupAssociations": [association | {"StatusMessage": MARKER}]}),
        ],
        (WEST, LIST): [(200, {"Firewalls": []})],
        (WEST, ASSOC): [
            (200, {"FirewallRuleGroupAssociations": [association], "NextToken": "denied"}),
            (403, {"__type": "AccessDeniedException", "message": MARKER}),
        ],
    }
    calls = {}

    def respond(region, request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        key = region, operation
        calls.setdefault(key, []).append(json.loads(request.body))
        status, response = replies[key].pop(0)
        return AWSResponse(
            request.url, status, {"x-amzn-requestid": MARKER}, Body(json.dumps(response).encode())
        )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for service in (NFW, DNS):
        for region in (EAST, WEST):
            client = clients[service, region] = session.client(service, region_name=region)
            client.meta.events.register("before-send", partial(respond, region))
    collectors = [c for c in default_collectors() if c.produces.keys() & {FIREWALLS, ASSOCIATIONS}]
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=(EAST, WEST))
    snapshot = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / snapshot.name
    assert not any(replies.values())
    assert calls[EAST, LIST][1]["NextToken"] == "more-fw"
    assert calls[EAST, ASSOC][1]["NextToken"] == "more-dns"
    assert calls[WEST, ASSOC][1]["NextToken"] == "denied"
    assert calls[EAST, DESCRIBE] == [{"FirewallArn": ARN}, {"FirewallArn": inaccessible}]
    assert _saved(root, FIREWALLS)["data"] == [
        firewall,
        {"FirewallArn": inaccessible, "DetailsStatus": "access_denied"},
    ]
    assert _saved(root, FIREWALLS, WEST)["data"] == []
    assert _saved(root, ASSOCIATIONS)["data"] == [association]
    denied = _saved(root, ASSOCIATIONS, WEST)
    assert denied["status"] == "access_denied" and denied["data"] is None
    for region, service, op in (
        (EAST, NFW, LIST),
        (EAST, NFW, DESCRIBE),
        (EAST, DNS, ASSOC),
        (WEST, DNS, ASSOC),
    ):
        assert MARKER not in json.dumps(_archive(root, service, op, region))


def test_inspection_raw_allowlist_is_collector_guarded(tmp_path):
    recorder = RawApiRecorder(tmp_path, clock=lambda: NOW, version="test")
    operation = DESCRIBE
    response = {"Firewall": {"FirewallArn": ARN, "Description": MARKER}}
    args = dict(
        service=NFW,
        operation=operation,
        region=EAST,
        client_region=EAST,
        endpoint_url=None,
        params={},
        started_at=NOW,
        finished_at=NOW,
        http_status=200,
        response_metadata={},
        response=response,
        error=None,
    )
    recorder.collector = "another_collector"
    recorder.capture(**args)
    assert _archive(tmp_path, NFW, operation)[-1]["response"] == response
    recorder.collector = "network_firewall"
    recorder.capture(**args)
    assert _archive(tmp_path, NFW, operation)[-1]["response"] == {"Firewall": {"FirewallArn": ARN}}
