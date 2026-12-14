"""Synthetic stubbed RDS pages, with privacy and failure coverage."""

import json

from drystone.collect.aws.rds_event_subscriptions import RdsEventSubscriptionsCollector
from tests.collect.aws.test_shared_reads import ACCOUNT, REGION, context, plain, stubbed


def test_rds_pagination_strips_identifiers():
    client, stub = stubbed("rds")
    own = f"arn:aws:sns:{REGION}:{ACCOUNT}:private-topic"
    foreign = f"arn:aws:sns:{REGION}:999999999999:private-foreign"
    stub.add_response(
        "describe_event_subscriptions",
        {
            "EventSubscriptionsList": [
                {
                    "CustSubscriptionId": "private-name",
                    "SnsTopicArn": own,
                    "SourceIdsList": ["private-db"],
                    "SourceType": "db-instance",
                    "EventCategoriesList": ["failure"],
                    "Status": "active",
                    "Enabled": True,
                }
            ],
            "Marker": "next",
        },
        {},
    )
    stub.add_response(
        "describe_event_subscriptions",
        {
            "EventSubscriptionsList": [
                {
                    "CustSubscriptionId": "private-other",
                    "SnsTopicArn": foreign,
                    "SourceIdsList": [],
                    "SourceType": "db-cluster",
                    "EventCategoriesList": [],
                    "Status": "active",
                    "Enabled": True,
                }
            ]
        },
        {"Marker": "next"},
    )
    with stub:
        (entry,) = RdsEventSubscriptionsCollector().collect(context({"rds": client}))
    result = plain(entry.data)
    assert result[0]["source_count"] == 1
    assert result[1]["topic_account_id"] == "999999999999"
    serialized = json.dumps(result)
    assert not any(
        secret in serialized for secret in ("private-name", "private-db", "private-foreign", own)
    )
