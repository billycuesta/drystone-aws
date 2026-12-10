"""CloudWatch Logs retention snapshots use real botocore with stubbed HTTP."""

import json

import pytest
from botocore.config import Config

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response

KEY = "logs/log_group_retention"
REGION = "us-east-1"
OTHER = "us-west-2"
OP = "DescribeLogGroups"
MARKER = "synthetic-private-log-metadata"


def capture(tmp_path, session, mode):
    seen = []

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        params = json.loads(request.body)
        seen.append((operation, params))
        status = 200
        if len(seen) == 1:
            body = (
                {"logGroups": []}
                if mode == "empty"
                else {
                    "logGroups": [
                        {
                            "logGroupName": "/example/finite",
                            "retentionInDays": 30,
                            "logGroupClass": "STANDARD",
                            "kmsKeyId": MARKER,
                            "description": MARKER,
                        }
                    ],
                    "nextToken": MARKER,
                }
            )
        elif mode == "failed":
            status, body = 403, {"__type": "AccessDeniedException", "message": MARKER}
        else:
            body = {
                "logGroups": [
                    {"logGroupName": "/example/forever", "logGroupClass": "INFREQUENT_ACCESS"},
                    {"logGroupName": "/example/delivery", "logGroupClass": "DELIVERY"},
                    {
                        "logGroupName": "/example/invalid",
                        "retentionInDays": [MARKER],
                        "logGroupClass": "STANDARD",
                    },
                    {"logGroupName": "/example/unknown", "logGroupClass": [MARKER]},
                ]
            }
            if mode == "invalid":
                body = {"logGroups": [{}]}
            elif mode == "repeat":
                body["nextToken"] = MARKER
            elif mode == "bad_token":
                body["nextToken"] = False
            elif mode == "duplicate":
                body = {"logGroups": [{"logGroupName": "/example/finite"}]}
        return response(request, json.dumps(body), status)

    def other(request, **_):
        return response(request, '{"logGroups": []}')

    clients = {}
    for region, stub in ((REGION, reply), (OTHER, other)):
        client = session.client(
            "logs", region_name=region, config=Config(retries={"max_attempts": 0})
        )
        client.meta.events.register("before-send", stub)
        clients["logs", region] = client
    ctx, _ = context(clients, (REGION, OTHER))
    owners = [c for c in default_collectors() if KEY in c.produces]
    assert len(owners) == 1, "missing CloudWatch Logs retention collector"
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    return root, seen, _saved(root, KEY, REGION), _archive(root, "logs", OP, REGION)


@pytest.mark.parametrize(
    "mode", ["ok", "empty", "failed", "invalid", "repeat", "bad_token", "duplicate"]
)
def test_log_group_retention_is_closed_paginated_and_fail_closed(tmp_path, session, mode):
    root, seen, saved, raw = capture(tmp_path, session, mode)
    assert seen == [(OP, {})] + ([] if mode == "empty" else [(OP, {"nextToken": MARKER})])
    assert MARKER not in json.dumps([saved, raw])
    assert saved["api_calls"] == ["logs:DescribeLogGroups"]
    assert all(record["params"] == {} and record["response_metadata"] == {} for record in raw)
    assert _saved(root, KEY, OTHER)["data"] == []
    if mode == "ok":
        assert saved["status"] == "collected"
        assert saved["data"] == [
            {"LogGroupName": "/example/delivery", "RetentionDays": 1},
            {"LogGroupName": "/example/finite", "RetentionDays": 30},
            {"LogGroupName": "/example/forever", "NeverExpires": True},
            {"LogGroupName": "/example/invalid"},
            {"LogGroupName": "/example/unknown"},
        ]
        assert (
            sorted(
                (row for record in raw for row in record["response"]["logGroups"]),
                key=lambda row: row["LogGroupName"],
            )
            == saved["data"]
        )
    elif mode == "empty":
        assert saved["status"] == "collected" and saved["data"] == []
    else:
        assert saved["status"] == ("access_denied" if mode == "failed" else "error")
        assert saved["data"] is None
    assert verify_snapshot(root).ok
