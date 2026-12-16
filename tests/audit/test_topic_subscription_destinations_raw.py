"""Raw archive of ListSubscriptionsByTopic keeps the same minimised destinations as evidence.

Synthetic values only. The endpoint markers below must appear in no file of the snapshot.
"""

import json

from drystone.collect.aws.topic_subscriptions import TopicSubscriptionsCollector
from tests.audit.test_phase9_raw_archive import every_file_text, records, run
from tests.collect.aws.test_shared_reads import ALERTS, plain, stubbed, subscription

LAMBDA = "arn:aws:lambda:us-east-1:123456789012:function:handler"
TOKEN = "RAW-TOKEN-9c1e-marker"
SMS = "+1-555-010-1234"
SUB_MARKER = "raw-subscription-marker-7"
PRIVATE = (TOKEN, SMS, "0101234", SUB_MARKER, "pw@", "/services/", "?token=")


def scenario():
    sns, stub = stubbed("sns")
    stub.add_response("list_topics", {"Topics": [{"TopicArn": ALERTS}]}, {})
    stub.add_response(
        "list_subscriptions_by_topic",
        {
            "Subscriptions": [
                subscription(f"{ALERTS}:{SUB_MARKER}", "email", "alice@example.com"),
                subscription("PendingConfirmation", "sms", SMS),
                subscription(
                    f"{ALERTS}:2",
                    "https",
                    f"https://user:pw@hooks.example.org/services/{TOKEN}?token={TOKEN}",
                ),
                subscription(f"{ALERTS}:3", "lambda", LAMBDA),
                subscription(f"{ALERTS}:4", "sqs", "https://example.org/not-an-arn"),
            ]
        },
        {"TopicArn": ALERTS},
    )
    return TopicSubscriptionsCollector(), {"sns": (sns, stub)}


def test_raw_destinations_equal_evidence_destinations_and_no_endpoint_survives(tmp_path):
    collector, clients = scenario()
    snapshot, entries = run(tmp_path, collector, clients)

    (evidence,) = [plain(entry.data) for entry in entries if entry.key == "sns/topic_subscriptions"]
    (topic,) = evidence
    (raw,) = [
        record
        for record in records(snapshot)
        if record["service"] == "sns" and record["operation"] == "ListSubscriptionsByTopic"
    ]
    archived = raw["response"]["Subscriptions"]
    assert all(set(row) == {"Protocol", "State", "Destination"} for row in archived)

    def key(row):
        return json.dumps(row, sort_keys=True)

    assert sorted(archived, key=key) == sorted(topic["Destinations"], key=key)
    expected = [
        {"Protocol": "email", "State": "confirmed", "Destination": "alice@example.com"},
        {"Protocol": "https", "State": "confirmed", "Destination": "hooks.example.org"},
        {"Protocol": "lambda", "State": "confirmed", "Destination": LAMBDA},
        {"Protocol": "sms", "State": "pending", "Destination": "***1234"},
        {"Protocol": "sqs", "State": "confirmed", "Destination": None},
    ]
    assert sorted(archived, key=key) == sorted(expected, key=key)
    for path, text in every_file_text(snapshot).items():
        for private in PRIVATE:
            assert private not in text, (path, private)
