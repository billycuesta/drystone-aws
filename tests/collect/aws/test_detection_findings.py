"""Detection coverage and finding aggregates: counts only, never finding bodies.

Real botocore clients with botocore Stubber responses (no network). Titles, resource
identifiers, addresses, bucket names and rule names must never reach saved evidence.
"""

import json
from collections.abc import Mapping
from datetime import UTC, datetime

import boto3
from botocore.stub import Stubber

from drystone.collect.aws.detection_findings import (
    CONFIG_AGGREGATORS_KEY,
    CONFIG_DELIVERY_KEY,
    CONFIG_RULES_KEY,
    DETECTION_CALLS,
    FINDINGS_KEY,
    GUARDDUTY_STATS_KEY,
    DetectionFindingsCollector,
)
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

ACCOUNT = "123456789012"
REGION = "us-east-1"
NOW = datetime(2026, 12, 1, tzinfo=UTC)
EMAIL = "alice.private@example.com"
BUCKET = "foreign-customer-bucket-do-not-show"
IP = "203.0.113.77"
SOFTWARE = "Software and Configuration Checks/AWS Security Best Practices"
TTPS = "TTPs/Discovery"
PRIVATE_NAMES = (EMAIL, BUCKET, IP, "rule-private-name", "agg-private-name", "channel-private")


class FixedSession:
    def __init__(self, clients):
        self._clients = clients

    def client(self, *, service_name, region_name, **kwargs):
        return self._clients[service_name, region_name]


def plain(value):
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return value


def stubbed(service):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client(service, region_name=REGION)
    return client, Stubber(client)


def run(hub=None, guard=None, config=None):
    """Collect with stubbed clients; each argument is a (client, stubber) pair."""
    clients = {}
    for name, pair in (("securityhub", hub), ("guardduty", guard), ("config", config)):
        pair = pair or stubbed(name)
        clients[name, REGION] = pair[0]
        pair[1].activate()
    ctx = CollectionContext(
        session=FixedSession(clients),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: NOW,
    )
    return {entry.key: entry for entry in DetectionFindingsCollector().collect(ctx)}


def no_guardduty():
    guard, stub = stubbed("guardduty")
    stub.add_response("list_detectors", {"DetectorIds": []}, None)
    return guard, stub


def no_config():
    config, stub = stubbed("config")
    stub.add_response("describe_compliance_by_config_rule", {"ComplianceByConfigRules": []}, None)
    stub.add_response("describe_delivery_channels", {"DeliveryChannels": []}, None)
    stub.add_response("describe_delivery_channel_status", {"DeliveryChannelsStatus": []}, None)
    stub.add_response("describe_configuration_aggregators", {"ConfigurationAggregators": []}, None)
    return config, stub


def finding(label, workflow, types, created):
    return {
        "Id": f"finding-{label}-{workflow}",
        "SchemaVersion": "2018-10-08",
        "ProductArn": f"arn:aws:securityhub:{REGION}:{ACCOUNT}:product/{ACCOUNT}/default",
        "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0",
        "AwsAccountId": ACCOUNT,
        "UpdatedAt": created,
        "Title": f"Bucket {BUCKET} open to {EMAIL} from {IP}",
        "Description": f"Owner {EMAIL} reached {IP}",
        "Resources": [{"Id": f"arn:aws:s3:::{BUCKET}", "Type": "AwsS3Bucket"}],
        "Severity": {"Label": label},
        "Workflow": {"Status": workflow},
        "RecordState": "ACTIVE",
        "Types": [types],
        "CreatedAt": created,
    }


def test_security_hub_findings_are_counted_across_pages_and_never_saved():
    hub, stub = stubbed("securityhub")
    stub.add_response(
        "get_findings",
        {
            "Findings": [
                finding("HIGH", "NEW", TTPS, "2026-11-30T00:00:00Z"),
                finding("LOW", "RESOLVED", SOFTWARE, "2026-01-01T00:00:00Z"),
            ],
            "NextToken": "page-2",
        },
        None,
    )
    stub.add_response(
        "get_findings", {"Findings": [finding("HIGH", "NEW", TTPS, "2026-11-30T00:00:00Z")]}, None
    )
    entries = run(hub=(hub, stub), guard=no_guardduty(), config=no_config())
    entry = entries[FINDINGS_KEY]

    assert entry.status is CollectionStatus.collected
    assert entry.api_calls == ("securityhub:GetFindings",)
    assert sorted(plain(entry.data)["rows"], key=str) == sorted(
        [
            {"Severity": "HIGH", "Workflow": "NEW", "Type": "TTPs", "Age": "0-7d", "Count": 2},
            {
                "Severity": "LOW",
                "Workflow": "RESOLVED",
                "Type": "Software and Configuration Checks",
                "Age": "over-90d",
                "Count": 1,
            },
        ],
        key=str,
    )
    saved = json.dumps(plain(entry.data))
    assert not [name for name in PRIVATE_NAMES if name in saved]


def test_guardduty_statistics_count_enabled_detectors_by_closed_severity():
    guard, stub = stubbed("guardduty")
    stub.add_response("list_detectors", {"DetectorIds": ["d-on", "d-off"]}, None)
    stub.add_response(
        "get_detector",
        {
            "ServiceRole": f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/guardduty",
            "Status": "ENABLED",
            "Features": [{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
        },
        None,
    )
    stub.add_response(
        "get_detector",
        {"ServiceRole": f"arn:aws:iam::{ACCOUNT}:role/off", "Status": "DISABLED"},
        None,
    )
    stub.add_response(
        "get_findings_statistics",
        {"FindingStatistics": {"CountBySeverity": {"1.5": 2, "7.5": 3}}},
        None,
    )
    entries = run(hub=None, guard=(guard, stub), config=no_config())
    entry = entries[GUARDDUTY_STATS_KEY]

    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == {
        "enabled_detectors": 1,
        "by_severity": [{"Severity": "HIGH", "Count": 3}, {"Severity": "LOW", "Count": 2}],
    }


def test_config_rules_are_counted_by_compliance_type_across_pages():
    config, stub = stubbed("config")
    stub.add_response(
        "describe_compliance_by_config_rule",
        {
            "ComplianceByConfigRules": [
                {
                    "ConfigRuleName": "rule-private-name",
                    "Compliance": {"ComplianceType": "COMPLIANT"},
                }
            ],
            "NextToken": "next",
        },
        None,
    )
    stub.add_response(
        "describe_compliance_by_config_rule",
        {
            "ComplianceByConfigRules": [
                {"ConfigRuleName": "a", "Compliance": {"ComplianceType": "NON_COMPLIANT"}},
                {"ConfigRuleName": "b", "Compliance": {"ComplianceType": "NON_COMPLIANT"}},
            ]
        },
        None,
    )
    stub.add_response("describe_delivery_channels", {"DeliveryChannels": []}, None)
    stub.add_response("describe_delivery_channel_status", {"DeliveryChannelsStatus": []}, None)
    stub.add_response("describe_configuration_aggregators", {"ConfigurationAggregators": []}, None)
    entries = run(hub=None, guard=no_guardduty(), config=(config, stub))
    entry = entries[CONFIG_RULES_KEY]

    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == {
        "by_type": [
            {"ComplianceType": "COMPLIANT", "Count": 1},
            {"ComplianceType": "NON_COMPLIANT", "Count": 2},
        ]
    }
    assert "rule-private-name" not in json.dumps(plain(entry.data))


def test_delivery_channel_and_aggregator_keep_booleans_and_status_only():
    config, stub = stubbed("config")
    stub.add_response("describe_compliance_by_config_rule", {"ComplianceByConfigRules": []}, None)
    stub.add_response(
        "describe_delivery_channels",
        {
            "DeliveryChannels": [
                {"name": "channel-private", "s3BucketName": BUCKET, "snsTopicARN": f"arn:{IP}"}
            ]
        },
        None,
    )
    stub.add_response(
        "describe_delivery_channel_status",
        {
            "DeliveryChannelsStatus": [
                {
                    "name": "channel-private",
                    "configSnapshotDeliveryInfo": {"lastStatus": "FAILURE"},
                }
            ]
        },
        None,
    )
    stub.add_response(
        "describe_configuration_aggregators",
        {
            "ConfigurationAggregators": [
                {
                    "ConfigurationAggregatorName": "agg-private-name",
                    "AccountAggregationSources": [{"AccountIds": [ACCOUNT], "AllAwsRegions": True}],
                }
            ]
        },
        None,
    )
    entries = run(hub=None, guard=no_guardduty(), config=(config, stub))

    assert plain(entries[CONFIG_DELIVERY_KEY].data) == {
        "channels": [{"HasBucket": True, "LastStatus": "FAILURE"}]
    }
    assert plain(entries[CONFIG_AGGREGATORS_KEY].data) == {
        "aggregators": [{"AllAwsRegions": True, "Organization": False}]
    }
    saved = json.dumps({key: plain(entry.data) for key, entry in entries.items()})
    assert not [name for name in PRIVATE_NAMES if name in saved]


def test_a_failed_page_makes_the_whole_region_an_error_never_partial():
    hub, stub = stubbed("securityhub")
    stub.add_response(
        "get_findings",
        {"Findings": [finding("HIGH", "NEW", TTPS, "2026-11-30T00:00:00Z")], "NextToken": "p2"},
        None,
    )
    stub.add_client_error("get_findings", service_error_code="InternalServerException")
    entry = run(hub=(hub, stub), guard=no_guardduty(), config=no_config())[FINDINGS_KEY]

    assert entry.status is CollectionStatus.error
    assert entry.data is None


def test_detection_calls_are_read_only_and_closed():
    declared = {call for calls in DetectionFindingsCollector.produces.values() for call in calls}
    assert declared == DETECTION_CALLS
    assert not [
        call
        for call in declared
        if call.split(":")[1].startswith(("Put", "Delete", "Create", "Update", "Publish", "Lookup"))
    ]
    assert "logs:FilterLogEvents" not in declared and "cloudtrail:LookupEvents" not in declared


def test_findings_are_filtered_to_the_audited_account_and_region():
    hub, stub = stubbed("securityhub")
    expected = {
        "Filters": {
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
            "AwsAccountId": [{"Value": ACCOUNT, "Comparison": "EQUALS"}],
            "Region": [{"Value": REGION, "Comparison": "EQUALS"}],
        },
        "MaxResults": 100,
    }
    stub.add_response("get_findings", {"Findings": []}, expected)
    entry = run(hub=(hub, stub), guard=no_guardduty(), config=no_config())[FINDINGS_KEY]

    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == {"rows": []}


def test_findings_beyond_the_page_cap_make_the_region_an_error_never_partial():
    hub, stub = stubbed("securityhub")
    # 100 is the page cap in detection_findings.py: a 101st page is never requested.
    for index in range(100):
        stub.add_response("get_findings", {"Findings": [], "NextToken": f"page-{index}"}, None)
    stub.add_response("get_findings", {"Findings": []}, None)
    entry = run(hub=(hub, stub), guard=no_guardduty(), config=no_config())[FINDINGS_KEY]

    assert entry.status is CollectionStatus.error
    assert entry.data is None
