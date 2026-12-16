"""EventBridge bus, rule and target reads: only the closed projections reach disk."""

import gzip
import json

from drystone.audit import events_rules_archive as archive
from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws.events import EVENTS_KEY, EventRulesCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus, load_snapshot
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_public_storage import response
from tests.collect.conftest import FIXED_TIME

REGION = "us-east-1"
ACCOUNT = "123456789012"
SECRET = "do-not-archive-events-test"
BUS_POLICY_SECRET = "do-not-archive-bus-policy-test"
BUS_ARN = f"arn:aws:events:{REGION}:{ACCOUNT}:event-bus/default"
TOPIC_ARN = f"arn:aws:sns:{REGION}:{ACCOUNT}:alerts"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{SECRET}"


def _rule(name):
    return {
        "Name": name,
        "Arn": f"arn:aws:events:{REGION}:{ACCOUNT}:rule/{name}",
        "State": "ENABLED",
        "EventBusName": "default",
        "EventPattern": '{"source":["aws.guardduty"]}',
        "Description": SECRET,
        "RoleArn": ROLE_ARN,
    }


def _target():
    return {
        "Id": "webhook",
        "Arn": TOPIC_ARN,
        "RoleArn": ROLE_ARN,
        "Input": f'{{"token":"{SECRET}"}}',
        "InputTransformer": {"InputTemplate": f'"{SECRET}"'},
        "HttpParameters": {"PathParameterValues": [SECRET]},
        "RetryPolicy": {"MaximumRetryAttempts": 2},
    }


def _archived(root, operation):
    return [
        json.loads(gzip.decompress(path.read_bytes()))
        for path in sorted((root / "raw" / "events" / operation).glob("*.json.gz"))
    ]


def test_snapshot_keeps_only_closed_projections_and_excludes_secrets(tmp_path, session):
    bodies = {
        archive.LIST_BUSES: {
            "EventBuses": [
                {
                    "Name": "default",
                    "Arn": BUS_ARN,
                    "Policy": json.dumps({"Id": BUS_POLICY_SECRET}),
                    "Description": SECRET,
                }
            ]
        },
        archive.LIST_RULES: {"Rules": [_rule("guardduty-alerts")]},
        archive.LIST_TARGETS: {"Targets": [_target()]},
    }

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        return response(request, json.dumps(bodies[operation]))

    client = session.client("events", region_name=REGION)
    client.meta.events.register("before-send", reply)
    ctx = CollectionContext(
        session=SingleClient(client),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=[EventRulesCollector()])
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok

    entry = load_snapshot(root).get(EVENTS_KEY, REGION)
    assert entry is not None and entry.status is CollectionStatus.collected
    evidence = entry.model_dump_json()
    assert BUS_POLICY_SECRET not in evidence and SECRET not in evidence

    for path in (root / "raw").rglob("*.json.gz"):
        archived = gzip.decompress(path.read_bytes()).decode()
        assert SECRET not in archived
        assert BUS_POLICY_SECRET not in archived

    (buses,) = _archived(root, archive.LIST_BUSES)
    assert buses["params"] == {}
    assert buses["response"] == {"EventBuses": [{"Name": "default", "Arn": BUS_ARN}]}
    (rules,) = _archived(root, archive.LIST_RULES)
    assert rules["params"] == {}
    assert rules["response"] == {
        "Rules": [
            {
                "Name": "guardduty-alerts",
                "Arn": f"arn:aws:events:{REGION}:{ACCOUNT}:rule/guardduty-alerts",
                "State": "ENABLED",
                "EventBusName": "default",
                "EventPattern": '{"source":["aws.guardduty"]}',
            }
        ]
    }
    (targets,) = _archived(root, archive.LIST_TARGETS)
    assert targets["response"] == {"Targets": [{"Id": "webhook", "Arn": TOPIC_ARN}]}


class SingleClient:
    def __init__(self, client):
        self._client = client

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        return self._client


def test_bus_projection_drops_request_and_response_pagination_tokens():
    result = archive.project_archive(
        "events",
        archive.LIST_BUSES,
        params={"NextToken": SECRET},
        response={"EventBuses": [{"Name": "default", "Arn": BUS_ARN}], "NextToken": SECRET},
        error=None,
        http_status=200,
    )
    assert result == ({}, {"EventBuses": [{"Name": "default", "Arn": BUS_ARN}]}, None, "success")


def test_rules_projection_drops_descriptions_roles_and_tokens():
    body, rules, error, status = archive.project_archive(
        "events",
        archive.LIST_RULES,
        params={"EventBusName": "default"},
        response={"Rules": [_rule("guardduty-alerts")], "NextToken": SECRET},
        error=None,
        http_status=200,
    )
    assert (body, error, status) == ({}, None, "success")
    assert set(rules["Rules"][0]) <= set(archive.RULE_FIELDS)
    assert {"Description", "RoleArn"}.isdisjoint(rules["Rules"][0])
    assert "NextToken" not in rules and SECRET not in repr(rules)


def test_targets_projection_keeps_id_and_arn_and_the_rule_name():
    params, targets, error, status = archive.project_archive(
        "events",
        archive.LIST_TARGETS,
        params={"Rule": "guardduty-alerts", "EventBusName": "default"},
        response={"Targets": [_target()], "NextToken": SECRET},
        error=None,
        http_status=200,
    )
    assert status == "success" and error is None
    assert params == {"Rule": "guardduty-alerts"}
    assert targets == {"Targets": [{"Id": "webhook", "Arn": TOPIC_ARN}]}
    assert SECRET not in repr(targets) and ROLE_ARN not in repr(targets)


def test_malformed_rule_listing_is_partial_and_archives_no_rows():
    result = archive.project_archive(
        "events",
        archive.LIST_RULES,
        params={},
        response={"Rules": [{"Arn": TOPIC_ARN}]},
        error=None,
        http_status=200,
    )
    assert result == ({}, None, None, "partial")


def test_access_denied_is_archived_as_an_error_code_only():
    result = archive.project_archive(
        "events",
        archive.LIST_TARGETS,
        params={"Rule": "guardduty-alerts"},
        response=None,
        error={"code": "AccessDeniedException", "message": SECRET},
        http_status=403,
    )
    assert result == ({}, None, {"code": archive.aws_error_code("AccessDeniedException")}, "error")
    assert SECRET not in repr(result)
