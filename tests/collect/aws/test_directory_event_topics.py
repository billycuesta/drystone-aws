"""Synthetic Directory Service reads never retain identifiers."""

import json

from drystone.collect.aws.directory_event_topics import DirectoryEventTopicsCollector
from tests.collect.aws.test_shared_reads import ACCOUNT, REGION, context, plain, stubbed


def test_directory_topics_and_privacy():
    client, stub = stubbed("ds")
    arn = f"arn:aws:sns:{REGION}:{ACCOUNT}:private-topic"
    stub.add_response(
        "describe_directories",
        {"DirectoryDescriptions": [{"DirectoryId": "d-1234567890", "Name": "secret.example"}]},
        {},
    )
    stub.add_response(
        "describe_event_topics",
        {
            "EventTopics": [
                {
                    "DirectoryId": "d-1234567890",
                    "TopicName": "private-name",
                    "TopicArn": arn,
                    "Status": "Registered",
                }
            ]
        },
        {},
    )
    with stub:
        (entry,) = DirectoryEventTopicsCollector().collect(context({"ds": client}))
    assert plain(entry.data)["has_directories"] is True
    assert plain(entry.data)["topics"][0]["topic"] == "own"
    assert not any(
        s in json.dumps(plain(entry.data))
        for s in ("private-name", "secret.example", "d-1234567890", arn)  # gitleaks:allow
    )


def test_external_topic_saves_account_only():
    client, stub = stubbed("ds")
    arn = f"arn:aws:sns:{REGION}:999999999999:private-foreign"
    stub.add_response(
        "describe_directories", {"DirectoryDescriptions": [{"DirectoryId": "d-1234567890"}]}, {}
    )
    stub.add_response(
        "describe_event_topics",
        {
            "EventTopics": [
                {
                    "DirectoryId": "d-1234567890",
                    "TopicName": "secret-topic",
                    "TopicArn": arn,
                    "Status": "Registered",
                }
            ]
        },
        {},
    )
    with stub:
        (entry,) = DirectoryEventTopicsCollector().collect(context({"ds": client}))
    text = json.dumps(plain(entry.data))
    assert plain(entry.data)["topics"][0]["topic_account_id"] == "999999999999"
    assert "secret-topic" not in text and arn not in text and "d-1234567890" not in text


def test_no_directories_does_not_read_topics():
    client, stub = stubbed("ds")
    stub.add_response("describe_directories", {"DirectoryDescriptions": []}, {})
    with stub:
        (entry,) = DirectoryEventTopicsCollector().collect(context({"ds": client}))
    assert plain(entry.data) == {"has_directories": False, "topics": []}
