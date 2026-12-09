import json

from drystone.collect.base import (
    CollectionContext,
    Collector,
    collect_call,
    collect_paginated_multi,
    run_collectors,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.core.runlog import RunLog

from .conftest import FIXED_TIME, stubbed_client


def events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_collect_call_transform_error_logs_collector_transform_not_second_aws_call(
    tmp_path, monkeypatch, session, ctx
):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    client, stub = stubbed_client(session, "iam")
    stub.add_response("list_account_aliases", {"AccountAliases": ["corp"]}, {})

    with RunLog(command="collect", args=["collect"]) as log:
        entry = collect_call(
            ctx,
            key="iam/account_aliases",
            region="global",
            client=client,
            operation="list_account_aliases",
            result_key="AccountAliases",
            api_calls=("iam:ListAccountAliases",),
            transform=lambda _: (_ for _ in ()).throw(ValueError("bad transform")),
        )

    log_events = events(log.path)
    aws_events = [event for event in log_events if event["event"] == "aws_call"]
    assert [event["status"] for event in aws_events] == ["success"]
    assert all(event.get("error_code") is None for event in aws_events)
    transform_event = next(event for event in log_events if event["event"] == "collector")
    assert transform_event["level"] == "error"
    assert transform_event["stage"] == "transform"
    assert transform_event["exception_type"] == "ValueError"
    assert "error_code" not in transform_event
    assert entry.status is CollectionStatus.error
    assert entry.error_code == "ValueError"


def test_collect_call_client_error_logs_one_aws_call_error(tmp_path, monkeypatch, session, ctx):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    client, stub = stubbed_client(session, "iam")
    stub.add_client_error(
        "list_account_aliases",
        service_error_code="AccessDeniedException",
        service_message="denied",
        http_status_code=403,
    )

    with RunLog(command="collect", args=["collect"]) as log:
        entry = collect_call(
            ctx,
            key="iam/account_aliases",
            region="global",
            client=client,
            operation="list_account_aliases",
            result_key="AccountAliases",
            api_calls=("iam:ListAccountAliases",),
        )

    aws_events = [event for event in events(log.path) if event["event"] == "aws_call"]
    assert [(event["status"], event["error_code"]) for event in aws_events] == [
        ("error", "AccessDeniedException")
    ]
    assert entry.status is CollectionStatus.access_denied


def test_collect_paginated_multi_transform_error_logs_collector_transform_not_second_aws_call(
    tmp_path, monkeypatch, session, ctx
):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    client, stub = stubbed_client(session, "iam")
    stub.add_response(
        "get_account_authorization_details",
        {
            "UserDetailList": [],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [],
            "IsTruncated": False,
        },
        {},
    )

    with RunLog(command="collect", args=["collect"]) as log:
        entry = collect_paginated_multi(
            ctx,
            key="iam/authorization_details",
            region="global",
            client=client,
            operation="get_account_authorization_details",
            result_keys=("UserDetailList", "GroupDetailList"),
            api_calls=("iam:GetAccountAuthorizationDetails",),
            transform=lambda _: (_ for _ in ()).throw(ValueError("bad transform")),
        )

    log_events = events(log.path)
    aws_events = [event for event in log_events if event["event"] == "aws_call"]
    assert [event["status"] for event in aws_events] == ["success"]
    assert all(event.get("error_code") is None for event in aws_events)
    transform_event = next(event for event in log_events if event["event"] == "collector")
    assert transform_event["level"] == "error"
    assert transform_event["stage"] == "transform"
    assert transform_event["exception_type"] == "ValueError"
    assert "error_code" not in transform_event
    assert entry.status is CollectionStatus.error
    assert entry.error_code == "ValueError"


def test_collect_paginated_multi_client_error_logs_one_aws_call_error(
    tmp_path, monkeypatch, session, ctx
):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    client, stub = stubbed_client(session, "iam")
    stub.add_client_error(
        "get_account_authorization_details",
        service_error_code="AccessDenied",
        service_message="denied",
        http_status_code=403,
    )

    with RunLog(command="collect", args=["collect"]) as log:
        entry = collect_paginated_multi(
            ctx,
            key="iam/authorization_details",
            region="global",
            client=client,
            operation="get_account_authorization_details",
            result_keys=("UserDetailList", "GroupDetailList"),
            api_calls=("iam:GetAccountAuthorizationDetails",),
        )

    aws_events = [event for event in events(log.path) if event["event"] == "aws_call"]
    assert [(event["status"], event["error_code"]) for event in aws_events] == [
        ("error", "AccessDenied")
    ]
    assert entry.status is CollectionStatus.access_denied


def test_collect_call_emits_aws_call_without_payload_or_evidence_sentinel(
    tmp_path, monkeypatch, session, ctx
):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    client, stub = stubbed_client(session, "iam")
    sentinel = "DO_NOT_LOG_EVIDENCE_SENTINEL"
    stub.add_response(
        "list_users",
        {
            "Users": [
                {
                    "Path": "/",
                    "UserName": sentinel,
                    "UserId": "AIDAI2XB3MQZXEXAMPLE1",
                    "Arn": "arn:aws:iam::123456789012:user/sentinel",
                    "CreateDate": "2026-01-01T00:00:00+00:00",
                }
            ],
            "IsTruncated": False,
        },
        {},
    )

    with RunLog(command="collect", args=["collect"]) as log:
        entry = collect_call(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=("iam:ListUsers",),
        )

    assert entry.status is CollectionStatus.collected
    text = log.path.read_text(encoding="utf-8")
    assert sentinel not in text
    aws_event = next(event for event in events(log.path) if event["event"] == "aws_call")
    assert (
        aws_event
        | {"service": "iam", "region": "global", "action": "list_users", "status": "success"}
        == aws_event
    )


class OneEntryCollector(Collector):
    service = "iam"
    produces = {"iam/account_summary": ("iam:GetAccountSummary",)}
    scope = "global"

    def collect(self, ctx: CollectionContext):
        yield EvidenceEntry(
            key="iam/account_summary",
            region="global",
            status=CollectionStatus.collected,
            data={"sentinel": "DO_NOT_LOG_EVIDENCE_SENTINEL"},
            api_calls=("iam:GetAccountSummary",),
            collected_at=FIXED_TIME,
        )


def test_run_collectors_emits_collector_event_without_evidence_data(tmp_path, monkeypatch, session):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    ctx = CollectionContext(
        session=session,
        account_id="123456789012",
        regions=("eu-west-1",),
        clock=lambda: FIXED_TIME,
    )

    with RunLog(command="collect", args=["collect"]) as log:
        snapshot = run_collectors(ctx, (OneEntryCollector(),))

    assert len(snapshot.entries) == 1
    text = log.path.read_text(encoding="utf-8")
    assert "DO_NOT_LOG_EVIDENCE_SENTINEL" not in text
    collector = next(event for event in events(log.path) if event["event"] == "collector")
    assert collector["key"] == "iam/account_summary"
    assert collector["region"] == "global"
    assert collector["status"] == "collected"
    assert collector["entries"] == 1
