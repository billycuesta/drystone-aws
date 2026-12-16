"""Stubbed EventBridge bus and rule pagination, target reduction and regional failures."""

import json

from drystone.collect.aws import EventRulesCollector, default_collectors
from drystone.collect.aws.events import EVENTS_KEY
from drystone.core.evidence import CollectionStatus
from tests.collect.aws.test_shared_reads import ACCOUNT, REGION, context, plain, stubbed

RULE_ARN = f"arn:aws:events:{REGION}:{ACCOUNT}:rule/guardduty-alerts"
TOPIC_ARN = f"arn:aws:sns:{REGION}:{ACCOUNT}:security-alerts"
SECRET = "FAKE-SECRET-VALUE-123"


def _rule(name, **extra):
    return {
        "Name": name,
        "Arn": f"arn:aws:events:{REGION}:{ACCOUNT}:rule/{name}",
        "State": "ENABLED",
        "EventBusName": "default",
        "EventPattern": '{"source":["aws.guardduty"]}',
        **extra,
    }


def _list_default_bus(stub):
    stub.add_response("list_event_buses", {"EventBuses": [{"Name": "default"}]}, {})


def test_rules_and_targets_are_paginated_and_reduced_to_id_and_arn():
    events, stub = stubbed("events")
    _list_default_bus(stub)
    stub.add_response(
        "list_rules",
        {"Rules": [_rule("guardduty-alerts")], "NextToken": "rules-2"},
        {"EventBusName": "default"},
    )
    stub.add_response(
        "list_targets_by_rule",
        {
            "Targets": [{"Id": "sns", "Arn": TOPIC_ARN}],
            "NextToken": "targets-2",
        },
        {"Rule": "guardduty-alerts", "EventBusName": "default"},
    )
    stub.add_response(
        "list_targets_by_rule",
        {"Targets": [{"Id": "queue", "Arn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:q"}]},
        {"Rule": "guardduty-alerts", "EventBusName": "default", "NextToken": "targets-2"},
    )
    stub.add_response(
        "list_rules",
        {"Rules": [_rule("config-changes", State="DISABLED", ScheduleExpression="rate(1 day)")]},
        {"EventBusName": "default", "NextToken": "rules-2"},
    )
    stub.add_response(
        "list_targets_by_rule",
        {"Targets": [{"Id": "lambda", "Arn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:f"}]},
        {"Rule": "config-changes", "EventBusName": "default"},
    )
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    assert entry.key == EVENTS_KEY
    assert entry.status is CollectionStatus.collected
    assert entry.api_calls == (
        "events:ListEventBuses",
        "events:ListRules",
        "events:ListTargetsByRule",
    )
    rows = plain(entry.data)
    assert [row["Name"] for row in rows] == ["guardduty-alerts", "config-changes"]
    assert rows[0]["Arn"] == RULE_ARN
    assert rows[0]["State"] == "ENABLED"
    assert rows[0]["EventBusName"] == "default"
    assert rows[0]["EventPattern"] == '{"source":["aws.guardduty"]}'
    assert rows[0]["ScheduleExpression"] is None
    assert rows[0]["Targets"] == [
        {"Id": "sns", "Arn": TOPIC_ARN},
        {"Id": "queue", "Arn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:q"},
    ]
    assert rows[1]["ScheduleExpression"] == "rate(1 day)"
    assert rows[1]["Targets"] == [
        {"Id": "lambda", "Arn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:f"}
    ]


def test_reads_rules_and_targets_on_default_custom_and_partner_buses_across_pages():
    events, stub = stubbed("events")
    bus_names = ("default", "central-alerts", "aws.partner/example.com/source")
    stub.add_response(
        "list_event_buses",
        {"EventBuses": [{"Name": bus_names[0]}], "NextToken": "buses-2"},
        {},
    )
    for i, bus in enumerate(bus_names):
        if i == 1:
            stub.add_response(
                "list_event_buses",
                {"EventBuses": [{"Name": name} for name in bus_names[1:]]},
                {"NextToken": "buses-2"},
            )
        rule = _rule("alerts", EventBusName=bus, RoleArn=SECRET, Description=SECRET)
        if i == 1:
            del rule["EventBusName"]  # The request still identifies the rule's bus.
        stub.add_response("list_rules", {"Rules": [rule]}, {"EventBusName": bus})
        stub.add_response(
            "list_targets_by_rule",
            {"Targets": [{"Id": f"target-{i}", "Arn": TOPIC_ARN}]},
            {"Rule": "alerts", "EventBusName": bus},
        )

    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.collected
    rows = plain(entry.data)
    assert [row["EventBusName"] for row in rows] == list(bus_names)
    for i, row in enumerate(rows):
        assert row == {
            "Name": "alerts",
            "Arn": f"arn:aws:events:{REGION}:{ACCOUNT}:rule/alerts",
            "State": "ENABLED",
            "EventBusName": bus_names[i],
            "EventPattern": '{"source":["aws.guardduty"]}',
            "ScheduleExpression": None,
            "Targets": [{"Id": f"target-{i}", "Arn": TOPIC_ARN}],
        }


def test_target_fields_other_than_id_and_arn_never_reach_evidence():
    events, stub = stubbed("events")
    _list_default_bus(stub)
    stub.add_response(
        "list_rules", {"Rules": [_rule("guardduty-alerts")]}, {"EventBusName": "default"}
    )
    stub.add_response(
        "list_targets_by_rule",
        {
            "Targets": [
                {
                    "Id": "webhook",
                    "Arn": TOPIC_ARN,
                    "RoleArn": f"arn:aws:iam::{ACCOUNT}:role/private-role",
                    "Input": f'{{"token":"{SECRET}"}}',
                    "InputTransformer": {"InputTemplate": f'"{SECRET}"'},
                    "HttpParameters": {"PathParameterValues": [SECRET]},
                    "RetryPolicy": {"MaximumRetryAttempts": 2},
                    "DeadLetterConfig": {"Arn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:dlq"},
                }
            ]
        },
        {"Rule": "guardduty-alerts", "EventBusName": "default"},
    )
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data)[0]["Targets"] == [{"Id": "webhook", "Arn": TOPIC_ARN}]
    serialized = json.dumps(plain(entry.data))
    for private in (SECRET, "private-role", "dlq", "InputTransformer", "HttpParameters", "Role"):
        assert private not in serialized


def test_access_denied_on_rules_is_a_declared_error_not_empty_data():
    events, stub = stubbed("events")
    _list_default_bus(stub)
    stub.add_client_error(
        "list_rules",
        service_error_code="AccessDeniedException",
        service_message="denied",
        http_status_code=403,
        expected_params={"EventBusName": "default"},
    )
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    assert entry.status is CollectionStatus.access_denied
    assert entry.data is None


def test_failure_on_a_later_bus_discards_rules_already_read_in_the_region():
    events, stub = stubbed("events")
    stub.add_response(
        "list_event_buses", {"EventBuses": [{"Name": "default"}, {"Name": "custom"}]}, {}
    )
    stub.add_response(
        "list_rules", {"Rules": [_rule("guardduty-alerts")]}, {"EventBusName": "default"}
    )
    stub.add_response(
        "list_targets_by_rule",
        {"Targets": [{"Id": "sns", "Arn": TOPIC_ARN}]},
        {"Rule": "guardduty-alerts", "EventBusName": "default"},
    )
    stub.add_client_error(
        "list_rules",
        service_error_code="InternalException",
        http_status_code=500,
        expected_params={"EventBusName": "custom"},
    )
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.error
    assert entry.error_code == "InternalException"
    assert entry.data is None


def test_repeated_bus_pagination_token_is_a_region_error():
    events, stub = stubbed("events")
    stub.add_response("list_event_buses", {"NextToken": "repeat"}, {})
    stub.add_response("list_event_buses", {"NextToken": "repeat"}, {"NextToken": "repeat"})
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    stub.assert_no_pending_responses()
    assert entry.status is CollectionStatus.error
    assert entry.data is None


def test_access_denied_on_a_target_listing_discards_the_whole_region():
    events, stub = stubbed("events")
    _list_default_bus(stub)
    stub.add_response(
        "list_rules", {"Rules": [_rule("guardduty-alerts")]}, {"EventBusName": "default"}
    )
    stub.add_client_error(
        "list_targets_by_rule",
        service_error_code="AccessDeniedException",
        service_message="denied",
        http_status_code=403,
        expected_params={"Rule": "guardduty-alerts", "EventBusName": "default"},
    )
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    assert entry.status is CollectionStatus.access_denied
    assert entry.data is None
    assert entry.error_code == "AccessDeniedException"
    assert "denied" not in (entry.error_message or "")


def test_rule_without_a_name_makes_the_region_an_error():
    events, stub = stubbed("events")
    _list_default_bus(stub)
    stub.add_response(
        "list_rules",
        {"Rules": [_rule("guardduty-alerts"), {"Arn": RULE_ARN}]},
        {"EventBusName": "default"},
    )
    stub.add_response(
        "list_targets_by_rule",
        {"Targets": [{"Id": "sns", "Arn": TOPIC_ARN}]},
        {"Rule": "guardduty-alerts", "EventBusName": "default"},
    )
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    assert entry.status is not CollectionStatus.collected
    assert entry.data is None


def test_empty_bus_is_a_valid_collected_result():
    events, stub = stubbed("events")
    _list_default_bus(stub)
    stub.add_response("list_rules", {"Rules": []}, {"EventBusName": "default"})
    with stub:
        (entry,) = EventRulesCollector().collect(context({"events": events}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == []


def test_events_rules_is_registered_once_and_is_a_review_evidence_type():
    from drystone.mcp.review_focus import evidence_types

    owners = [c for c in default_collectors() if EVENTS_KEY in c.produces]
    assert len(owners) == 1 and isinstance(owners[0], EventRulesCollector)
    assert EVENTS_KEY in evidence_types()
