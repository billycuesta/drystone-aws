"""SNS subscription destinations: one minimised value per protocol, never the raw endpoint.

Synthetic values only: example.com, example.org, documentation numbers and ARNs with the
documentation account id. Each endpoint below carries a marker that must never be saved.
"""

import pytest

from drystone.audit.phase9_archive import subscription_destination
from drystone.collect.aws.topic_subscriptions import TopicSubscriptionsCollector
from drystone.core.evidence import CollectionStatus
from tests.collect.aws.test_shared_reads import ALERTS, context, plain, stubbed, subscription

LAMBDA = "arn:aws:lambda:us-east-1:123456789012:function:handler"
SQS = "arn:aws:sqs:us-east-1:123456789012:queue-one"
FIREHOSE = "arn:aws:firehose:us-east-1:123456789012:deliverystream/stream-one"
APPLICATION = "arn:aws:sns:us-east-1:123456789012:app/GCM/example-app"
WEB_TOKEN = "TOKEN-7f3a-marker"
SUB_MARKER = "subscription-marker-42"
SMS = "+1-555-010-1234"

RULES = [
    ("email", "alice@example.com", "alice@example.com"),
    ("email-json", "ops@example.org", "ops@example.org"),
    ("sms", SMS, "***1234"),
    ("sms", "+1 (555) 010-9876", "***9876"),
    (
        "https",
        f"https://user:pw@hooks.example.org:8443/services/{WEB_TOKEN}?k=v#f",
        "hooks.example.org",
    ),
    ("http", "http://Hooks.Example.ORG/plain", "hooks.example.org"),
    ("lambda", LAMBDA, LAMBDA),
    ("sqs", SQS, SQS),
    ("firehose", FIREHOSE, FIREHOSE),
    ("application", APPLICATION, None),
    ("other", "carrier-pigeon-endpoint", None),
]

MALFORMED = [
    ("email", None),
    ("email", 12345),
    ("email", ["alice@example.com"]),
    ("email", "not-an-address"),
    ("email", "alice@example"),
    ("email", "a b@example.com"),
    ("email", "alice@example.com?subject=x"),
    ("sms", None),
    ("sms", "call-me"),
    ("sms", "+1"),
    ("sms", "1234"),
    ("sms", "+1 555 0101 ext 9"),
    ("https", None),
    ("https", "not a url"),
    ("https", "https://[bad/x"),
    ("https", "https://example.org:99999/x"),
    ("https", "https:///path"),
    ("https", "https://192.0.2.10/token"),
    ("https", "ftp://example.org/x"),
    ("http", "https://example.org/x"),
    ("lambda", "my-function"),
    ("lambda", SQS),
    ("sqs", LAMBDA),
    ("firehose", "arn:aws:firehose:us-east-1:123456789012:deliverystream/a b"),
    ("application", None),
]


@pytest.mark.parametrize(("protocol", "endpoint", "expected"), RULES)
def test_each_protocol_keeps_only_its_minimised_destination(protocol, endpoint, expected):
    assert subscription_destination(protocol, endpoint) == expected


@pytest.mark.parametrize(("protocol", "endpoint"), MALFORMED)
def test_malformed_or_unexpected_endpoints_keep_no_destination(protocol, endpoint):
    assert subscription_destination(protocol, endpoint) is None


def collect(rows):
    sns, stub = stubbed("sns")
    stub.add_response("list_topics", {"Topics": [{"TopicArn": ALERTS}]}, {})
    stub.add_response("list_subscriptions_by_topic", {"Subscriptions": rows}, {"TopicArn": ALERTS})
    with stub:
        (entry,) = TopicSubscriptionsCollector().collect(context({"sns": sns}))
    assert entry.status is CollectionStatus.collected
    return entry


def test_collector_keeps_counts_and_one_destination_per_protocol_and_hides_the_rest():
    entry = collect(
        [
            subscription(f"{ALERTS}:1", "email", "alice@example.com"),
            subscription(f"{ALERTS}:2", "email-json", "ops@example.org"),
            subscription("PendingConfirmation", "sms", SMS),
            subscription(
                f"{ALERTS}:3",
                "https",
                f"https://user:pw@hooks.example.org:8443/a/{WEB_TOKEN}?token={WEB_TOKEN}",
            ),
            subscription(f"{ALERTS}:4", "http", "http://hooks.example.org/plain"),
            subscription(f"{ALERTS}:5", "lambda", LAMBDA),
            subscription(f"{ALERTS}:6", "sqs", SQS),
            subscription(f"{ALERTS}:7", "firehose", FIREHOSE),
            subscription(f"{ALERTS}:{SUB_MARKER}", "application", APPLICATION),
        ]
    )
    (row,) = plain(entry.data)
    assert row["Subscriptions"] == [
        {"Protocol": "application", "State": "confirmed", "Count": 1},
        {"Protocol": "email", "State": "confirmed", "Count": 1},
        {"Protocol": "email-json", "State": "confirmed", "Count": 1},
        {"Protocol": "firehose", "State": "confirmed", "Count": 1},
        {"Protocol": "http", "State": "confirmed", "Count": 1},
        {"Protocol": "https", "State": "confirmed", "Count": 1},
        {"Protocol": "lambda", "State": "confirmed", "Count": 1},
        {"Protocol": "sms", "State": "pending", "Count": 1},
        {"Protocol": "sqs", "State": "confirmed", "Count": 1},
    ]
    assert row["Destinations"] == [
        {"Protocol": "application", "State": "confirmed", "Destination": None},
        {"Protocol": "email", "State": "confirmed", "Destination": "alice@example.com"},
        {"Protocol": "email-json", "State": "confirmed", "Destination": "ops@example.org"},
        {"Protocol": "firehose", "State": "confirmed", "Destination": FIREHOSE},
        {"Protocol": "http", "State": "confirmed", "Destination": "hooks.example.org"},
        {"Protocol": "https", "State": "confirmed", "Destination": "hooks.example.org"},
        {"Protocol": "lambda", "State": "confirmed", "Destination": LAMBDA},
        {"Protocol": "sms", "State": "pending", "Destination": "***1234"},
        {"Protocol": "sqs", "State": "confirmed", "Destination": SQS},
    ]
    saved = repr(entry.data)
    for private in (SMS, "0101234", WEB_TOKEN, "/a/", "?token", "pw@", SUB_MARKER, "Owner"):
        assert private not in saved


def test_malformed_endpoints_are_counted_but_keep_no_destination():
    entry = collect(
        [
            subscription(f"{ALERTS}:1", "email", "not-an-address"),
            subscription(f"{ALERTS}:2", "sms", "call-me"),
            subscription(f"{ALERTS}:3", "https", "https://[bad/x"),
            subscription(f"{ALERTS}:4", "sqs", "https://example.org/queue"),
        ]
    )
    (row,) = plain(entry.data)
    assert [sub["Count"] for sub in row["Subscriptions"]] == [1, 1, 1, 1]
    assert [dest["Destination"] for dest in row["Destinations"]] == [None, None, None, None]
