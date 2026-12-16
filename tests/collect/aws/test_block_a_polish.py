"""Block A polish (ticket 12): collector rules from the independent review of block A.

Real botocore clients with Stubber responses, no network. Foreign identifiers, error text
and unknown subscription states must never reach saved evidence.
"""

from drystone.collect.aws import TopicSubscriptionsCollector, TrailPropertiesCollector
from drystone.collect.aws.cloudtrail import CloudTrailCollector
from drystone.core.evidence import CollectionStatus
from tests.collect.aws import test_log_source_reads as logs
from tests.collect.aws.test_shared_reads import (
    ACCOUNT,
    REGION,
    TRAIL,
    context,
    plain,
    stubbed,
    subscription,
)

ALERTS = f"arn:aws:sns:{REGION}:{ACCOUNT}:alerts"
FOREIGN = "999999999999"
FOREIGN_TRAIL = f"arn:aws:cloudtrail:{REGION}:{FOREIGN}:trail/org-shadow"


def test_subscription_is_confirmed_only_for_a_real_subscription_arn():
    sns, stub = stubbed("sns")
    stub.add_response("list_topics", {"Topics": [{"TopicArn": ALERTS}]}, {})
    stub.add_response(
        "list_subscriptions_by_topic",
        {
            "Subscriptions": [
                subscription(f"{ALERTS}:1", "sqs", "https://sqs.example/queue"),
                subscription("Deleted", "sqs", "https://sqs.example/gone"),
                subscription("PendingConfirmation", "email", "bob@example.com"),
            ]
        },
        {"TopicArn": ALERTS},
    )
    with stub:
        (entry,) = TopicSubscriptionsCollector().collect(context({"sns": sns}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {
            "TopicArn": ALERTS,
            "Subscriptions": [
                {"Protocol": "email", "State": "pending", "Count": 1},
                {"Protocol": "sqs", "State": "confirmed", "Count": 1},
                {"Protocol": "sqs", "State": "unknown", "Count": 1},
            ],
            "Destinations": [
                {"Protocol": "email", "State": "pending", "Destination": "bob@example.com"},
                {"Protocol": "sqs", "State": "confirmed", "Destination": None},
                {"Protocol": "sqs", "State": "unknown", "Destination": None},
            ],
        }
    ]


def test_subscription_failure_keeps_the_aws_error_code_and_no_message():
    sns, stub = stubbed("sns")
    stub.add_client_error(
        "list_topics",
        service_error_code="AccessDenied",
        service_message=f"principal arn:aws:iam::{FOREIGN}:role/x denied on {ALERTS}",
        http_status_code=403,
    )
    with stub:
        (entry,) = TopicSubscriptionsCollector().collect(context({"sns": sns}))
    assert entry.status is not CollectionStatus.collected
    assert entry.error_code == "AccessDenied"
    assert entry.error_message == "AccessDenied"
    text = repr(entry)
    assert FOREIGN not in text and "principal" not in text and ALERTS not in text


def test_trail_properties_name_a_foreign_trail_without_its_arn():
    cloudtrail, stub = stubbed("cloudtrail")
    stub.add_response(
        "describe_trails",
        {
            "trailList": [
                {
                    "TrailARN": FOREIGN_TRAIL,
                    "HomeRegion": REGION,
                    "IsMultiRegionTrail": True,
                    "IsOrganizationTrail": True,
                },
                {"TrailARN": TRAIL, "HomeRegion": REGION, "IsMultiRegionTrail": True},
            ]
        },
        {"includeShadowTrails": True},
    )
    with stub:
        (entry,) = TrailPropertiesCollector().collect(context({"cloudtrail": cloudtrail}))
    assert plain(entry.data) == [
        {
            "TrailName": "org-shadow",
            "HomeRegion": REGION,
            "IsMultiRegionTrail": True,
            "IsOrganizationTrail": True,
        },
        {"TrailARN": TRAIL, "HomeRegion": REGION, "IsMultiRegionTrail": True},
    ]
    assert FOREIGN not in repr(entry.data)


def test_trail_coverage_and_descriptions_keep_no_foreign_trail_arn():
    cloudtrail, stub = stubbed("cloudtrail")
    stub.add_response(
        "describe_trails",
        {
            "trailList": [
                {"TrailARN": FOREIGN_TRAIL, "HomeRegion": REGION, "IsMultiRegionTrail": True}
            ]
        },
        {"includeShadowTrails": True},
    )
    stub.add_response("get_trail_status", {"IsLogging": True}, {"Name": FOREIGN_TRAIL})
    stub.add_response("get_event_selectors", {"EventSelectors": []}, {"TrailName": FOREIGN_TRAIL})
    with stub:
        descriptions, coverage = CloudTrailCollector().collect(context({"cloudtrail": cloudtrail}))
    assert plain(descriptions.data) == [
        {
            "TrailName": "org-shadow",
            "CloudWatchLogsLogGroupArn": None,
            "S3BucketName": None,
            "KmsKeyId": None,
        }
    ]
    (row,) = plain(coverage.data)
    assert row["TrailName"] == "org-shadow" and row["IsLogging"] is True
    assert "TrailARN" not in row
    assert FOREIGN not in repr(descriptions.data) + repr(coverage.data)


def test_cloudtrail_failure_keeps_only_the_error_code():
    cloudtrail, stub = stubbed("cloudtrail")
    stub.add_client_error(
        "describe_trails",
        service_error_code="AccessDenied",
        service_message=f"denied for arn:aws:iam::{FOREIGN}:role/x",
        http_status_code=403,
        expected_params={"includeShadowTrails": True},
    )
    with stub:
        entries = list(TrailPropertiesCollector().collect(context({"cloudtrail": cloudtrail})))
    (entry,) = entries
    assert entry.error_message == "AccessDenied"
    assert FOREIGN not in repr(entry)


def test_non_arn_kms_identifier_is_not_reported_as_outside_the_account():
    cloudtrail, stub = stubbed("cloudtrail")
    stub.add_response(
        "describe_trails",
        {
            "trailList": [
                {
                    "TrailARN": TRAIL,
                    "HomeRegion": REGION,
                    "IsMultiRegionTrail": True,
                    "KmsKeyId": "alias/example-key",
                }
            ]
        },
        {"includeShadowTrails": True},
    )
    with stub:
        (entry,) = TrailPropertiesCollector().collect(context({"cloudtrail": cloudtrail}))
    (row,) = plain(entry.data)
    assert row["KmsEncrypted"] is True
    assert "KmsKeyInAccount" not in row


def test_flow_log_keeps_the_log_group_name_only_when_the_group_is_in_the_audited_account():
    ec2, stub = logs.stubbed("ec2")
    own = f"arn:aws:logs:{logs.REGION}:{logs.ACCOUNT}:log-group:/example/app:*"
    stub.add_response(
        "describe_flow_logs",
        {
            "FlowLogs": [
                logs.flow_log("fl-1", "vpc-1", "cloud-watch-logs", own),
                logs.flow_log(
                    "fl-2",
                    "vpc-2",
                    "cloud-watch-logs",
                    f"arn:aws:logs:{logs.REGION}:{logs.FOREIGN}:log-group:{logs.FOREIGN_GROUP}",
                ),
            ]
        },
    )
    with stub:
        entry = logs.one(logs.FlowLogsCollector(), logs.context({"ec2": ec2}))
    rows = {row["FlowLogId"]: row for row in logs.plain(entry.data)}
    assert rows["fl-1"]["LogGroupName"] == "/example/app"
    assert rows["fl-1"]["Destination"] == {"Service": "logs", "InAccount": True}
    assert "LogGroupName" not in rows["fl-2"]
    assert logs.FOREIGN_GROUP not in repr(entry.data)
