"""Shared phase 9 reads: topic subscriptions by protocol and state, trail properties.

Real botocore clients with botocore Stubber responses (no network). Endpoints,
addresses and bucket names of foreign resources must never reach saved evidence.
"""

from collections.abc import Mapping
from datetime import UTC, datetime

import boto3
from botocore.stub import Stubber

from drystone.collect.aws import TopicSubscriptionsCollector, TrailPropertiesCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

ACCOUNT = "123456789012"
REGION = "us-east-1"
NOW = datetime(2026, 12, 1, tzinfo=UTC)
ALERTS = f"arn:aws:sns:{REGION}:{ACCOUNT}:alerts"
PAGER = f"arn:aws:sns:{REGION}:{ACCOUNT}:pager"
TRAIL = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/org"
TRAIL_TWO = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/local"
KMS = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/example"
SUB_KEY = "sns/topic_subscriptions"
TRAIL_KEY = "cloudtrail/trail_properties"


class FixedSession:
    def __init__(self, clients):
        self._clients = clients

    def client(self, *, service_name, region_name, **kwargs):
        return self._clients[service_name, region_name]


def plain(value):
    """EvidenceEntry freezes data into mappings and tuples; compare as plain JSON-like values."""
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return value


def stubbed(service):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client(service, region_name=REGION)
    return client, Stubber(client)


def context(client_by_service):
    return CollectionContext(
        session=FixedSession(
            {(name, REGION): client for name, client in client_by_service.items()}
        ),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: NOW,
    )


def subscription(arn, protocol, endpoint):
    return {"SubscriptionArn": arn, "Owner": ACCOUNT, "Protocol": protocol, "Endpoint": endpoint}


def test_subscriptions_are_counted_by_protocol_and_state_across_pages():
    sns, stub = stubbed("sns")
    stub.add_response("list_topics", {"Topics": [{"TopicArn": PAGER}, {"TopicArn": ALERTS}]}, {})
    stub.add_response(
        "list_subscriptions_by_topic",
        {
            "Subscriptions": [
                subscription(f"{ALERTS}:1", "email", "alice@example.com"),
                subscription(f"{ALERTS}:2", "sqs", "https://sqs.example/queue"),
            ],
            "NextToken": "page-two",
        },
        {"TopicArn": ALERTS},
    )
    stub.add_response(
        "list_subscriptions_by_topic",
        {
            "Subscriptions": [
                subscription("PendingConfirmation", "email", "bob@example.com"),
                subscription("PendingConfirmation", "carrier-pigeon", "10.0.0.7"),
            ]
        },
        {"TopicArn": ALERTS, "NextToken": "page-two"},
    )
    stub.add_response("list_subscriptions_by_topic", {"Subscriptions": []}, {"TopicArn": PAGER})
    with stub:
        entries = list(TopicSubscriptionsCollector().collect(context({"sns": sns})))
    (entry,) = entries
    assert entry.key == SUB_KEY and entry.status is CollectionStatus.collected
    assert entry.api_calls == ("sns:ListTopics", "sns:ListSubscriptionsByTopic")
    assert plain(entry.data) == [
        {
            "TopicArn": ALERTS,
            "Subscriptions": [
                {"Protocol": "email", "State": "confirmed", "Count": 1},
                {"Protocol": "email", "State": "pending", "Count": 1},
                {"Protocol": "other", "State": "pending", "Count": 1},
                {"Protocol": "sqs", "State": "confirmed", "Count": 1},
            ],
            "Destinations": [
                {"Protocol": "email", "State": "confirmed", "Destination": "alice@example.com"},
                {"Protocol": "email", "State": "pending", "Destination": "bob@example.com"},
                {"Protocol": "other", "State": "pending", "Destination": None},
                {"Protocol": "sqs", "State": "confirmed", "Destination": None},
            ],
        },
        {"TopicArn": PAGER, "Subscriptions": [], "Destinations": []},
    ]
    saved = repr([entry.data for entry in entries])
    for private in ("sqs.example", "10.0.0.7", "Endpoint", f"{ALERTS}:1"):
        assert private not in saved


def test_subscription_read_failure_on_a_later_page_discards_the_whole_region():
    sns, stub = stubbed("sns")
    stub.add_response("list_topics", {"Topics": [{"TopicArn": ALERTS}]}, {})
    stub.add_response(
        "list_subscriptions_by_topic",
        {
            "Subscriptions": [subscription(f"{ALERTS}:1", "email", "alice@example.com")],
            "NextToken": "page-two",
        },
        {"TopicArn": ALERTS},
    )
    stub.add_client_error(
        "list_subscriptions_by_topic",
        service_error_code="AuthorizationError",
        service_message="denied",
        http_status_code=403,
        expected_params={"TopicArn": ALERTS, "NextToken": "page-two"},
    )
    with stub:
        (entry,) = TopicSubscriptionsCollector().collect(context({"sns": sns}))
    assert entry.status is not CollectionStatus.collected
    assert entry.data is None


def test_foreign_topic_in_listing_makes_the_region_an_error():
    sns, stub = stubbed("sns")
    foreign = "arn:aws:sns:us-east-1:999999999999:elsewhere"
    stub.add_response("list_topics", {"Topics": [{"TopicArn": foreign}]}, {})
    with stub:
        (entry,) = TopicSubscriptionsCollector().collect(context({"sns": sns}))
    assert entry.status is not CollectionStatus.collected
    assert entry.data is None


def test_trail_properties_keep_closed_booleans_and_omit_foreign_identifiers():
    cloudtrail, stub = stubbed("cloudtrail")
    stub.add_response(
        "describe_trails",
        {
            "trailList": [
                {
                    "TrailARN": TRAIL,
                    "HomeRegion": REGION,
                    "IsMultiRegionTrail": True,
                    "IsOrganizationTrail": True,
                    "LogFileValidationEnabled": False,
                    "KmsKeyId": KMS,
                    "S3BucketName": "partner-archive-bucket",
                    "CloudWatchLogsLogGroupArn": "arn:aws:logs:x",
                    "Name": "org",
                },
                {"TrailARN": TRAIL_TWO, "HomeRegion": REGION, "IsMultiRegionTrail": False},
            ]
        },
        {"includeShadowTrails": True},
    )
    with stub:
        (entry,) = TrailPropertiesCollector().collect(context({"cloudtrail": cloudtrail}))
    assert entry.key == TRAIL_KEY and entry.status is CollectionStatus.collected
    assert entry.api_calls == ("cloudtrail:DescribeTrails",)
    assert plain(entry.data) == [
        {
            "TrailARN": TRAIL,
            "HomeRegion": REGION,
            "IsMultiRegionTrail": True,
            "IsOrganizationTrail": True,
            "LogFileValidationEnabled": False,
            "KmsEncrypted": True,
            "KmsKeyInAccount": True,
        },
        {"TrailARN": TRAIL_TWO, "HomeRegion": REGION, "IsMultiRegionTrail": False},
    ]
    saved = repr(list(entry.data))
    for private in ("partner-archive-bucket", "arn:aws:logs", "Name", KMS):
        assert private not in saved


class _WrongTypes:
    """Duck-typed client: Stubber refuses wrongly typed responses, so this case needs one."""

    def describe_trails(self, **kwargs):
        return {
            "trailList": [
                {
                    "TrailARN": TRAIL,
                    "HomeRegion": 7,
                    "IsMultiRegionTrail": "yes",
                    "LogFileValidationEnabled": None,
                    "KmsKeyId": "",
                }
            ]
        }


def test_wrongly_typed_trail_fields_are_omitted_never_null():
    (entry,) = TrailPropertiesCollector().collect(context({"cloudtrail": _WrongTypes()}))
    assert entry.status is CollectionStatus.collected
    assert list(entry.data) == [{"TrailARN": TRAIL, "KmsEncrypted": False}]


def test_trail_listing_failure_is_declared_not_empty():
    cloudtrail, stub = stubbed("cloudtrail")
    stub.add_client_error(
        "describe_trails",
        service_error_code="AccessDeniedException",
        service_message="denied",
        http_status_code=403,
        expected_params={"includeShadowTrails": True},
    )
    with stub:
        (entry,) = TrailPropertiesCollector().collect(context({"cloudtrail": cloudtrail}))
    assert entry.status is not CollectionStatus.collected
    assert entry.data is None


def test_new_keys_are_registered_once_in_default_collectors():
    from drystone.collect.aws import default_collectors

    owners = {key: c for c in default_collectors() for key in c.produces}
    assert isinstance(owners[SUB_KEY], TopicSubscriptionsCollector)
    assert isinstance(owners[TRAIL_KEY], TrailPropertiesCollector)
