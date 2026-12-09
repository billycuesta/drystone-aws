import gzip
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from botocore.awsrequest import AWSResponse
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from drystone.audit.raw import RawApiRecorder, _jsonable
from drystone.collect.base import CollectionContext, collect_call, collect_paginated, run_collectors
from drystone.collect.session import _register_raw_recorder, make_client
from drystone.core.evidence import CollectionStatus

from .conftest import FIXED_TIME


class DirectCollector:
    service = "iam"
    scope = "global"
    produces = {"iam/users": ("iam:ListUsers",)}

    def collect(self, ctx):
        client = ctx.client("iam", "global")
        yield collect_call(
            ctx,
            key="iam/users",
            region="global",
            client=client,
            operation="list_users",
            result_key="Users",
            api_calls=("iam:ListUsers",),
        )


def recorded_client(session, service, region, recorder):
    client = make_client(session, service, region, raw_recorder=recorder, clock=lambda: FIXED_TIME)
    stub = Stubber(client)
    stub.activate()
    return client, stub


def read_gzip_json(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return json.load(handle)


def iam_user(name: str):
    return {
        "Path": "/",
        "UserName": name,
        "UserId": "AIDACKCEVSQ6C2EXAMPLE",
        "Arn": f"arn:aws:iam::123456789012:user/{name}",
        "CreateDate": datetime(2026, 1, 1, tzinfo=UTC),
    }


def test_raw_recorder_captures_stubbed_call_params_response_and_index(tmp_path, session):
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="9.9.9")
    client, stub = recorded_client(session, "iam", "global", recorder)
    stub.add_response(
        "get_account_summary",
        {"SummaryMap": {"Users": 1}, "ResponseMetadata": {"RequestId": "req-1"}},
        {},
    )

    entry = collect_call(
        CollectionContext(
            session=session,
            account_id="123456789012",
            regions=("eu-west-1",),
            clock=lambda: FIXED_TIME,
            raw_recorder=recorder,
        ),
        key="iam/account_summary",
        region="global",
        client=client,
        operation="get_account_summary",
        result_key="SummaryMap",
        api_calls=("iam:GetAccountSummary",),
    )
    recorder.write_index()

    assert entry.status is CollectionStatus.collected
    record = read_gzip_json(tmp_path / "raw" / "iam" / "GetAccountSummary" / "global-0001.json.gz")
    assert record["service"] == "iam"
    assert record["operation"] == "GetAccountSummary"
    assert record["region"] == "global"
    assert record["client_region"] == "aws-global"
    assert record["params"] == {}
    assert record["http_status"] == 200
    assert record["response_metadata"]["RequestId"] == "req-1"
    assert record["response"]["SummaryMap"] == {"Users": 1}
    assert record["drystone_version"] == "9.9.9"
    assert "Authorization" not in json.dumps(record)
    index = json.loads((tmp_path / "raw" / "index.json").read_text(encoding="utf-8"))
    assert index[0]["path"] == "raw/iam/GetAccountSummary/global-0001.json.gz"
    assert index[0]["status"] == "success"


def test_raw_recorder_captures_paginated_pages_and_serializes_values(tmp_path, session):
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="9.9.9")
    client, stub = recorded_client(session, "iam", "global", recorder)
    stub.add_response(
        "list_users", {"Users": [iam_user("a")], "Marker": "next", "IsTruncated": True}, {}
    )
    stub.add_response("list_users", {"Users": [iam_user("b")]}, {"Marker": "next"})

    entry = collect_paginated(
        CollectionContext(
            session=session,
            account_id="123456789012",
            regions=("eu-west-1",),
            clock=lambda: FIXED_TIME,
            raw_recorder=recorder,
        ),
        key="iam/users",
        region="global",
        client=client,
        operation="list_users",
        result_key="Users",
        api_calls=("iam:ListUsers",),
    )
    recorder.write_index()

    assert [user["UserName"] for user in entry.data] == ["a", "b"]
    first = read_gzip_json(tmp_path / "raw" / "iam" / "ListUsers" / "global-0001.json.gz")
    second = read_gzip_json(tmp_path / "raw" / "iam" / "ListUsers" / "global-0002.json.gz")
    assert first["response"]["Users"][0]["CreateDate"] == "2026-01-01T00:00:00Z"
    assert _jsonable(b"abc") == {"__bytes_b64__": "YWJj"}
    assert second["params"] == {"Marker": "next"}


def test_raw_recorder_records_errors_and_deterministic_gzip(tmp_path, session):
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="9.9.9")
    client, stub = recorded_client(session, "s3", "eu-west-1", recorder)
    stub.add_client_error(
        "get_bucket_location",
        service_error_code="AccessDenied",
        service_message="denied",
        http_status_code=403,
        expected_params={"Bucket": "example"},
    )

    entry = collect_call(
        CollectionContext(
            session=session,
            account_id="123456789012",
            regions=("eu-west-1",),
            clock=lambda: FIXED_TIME,
            raw_recorder=recorder,
        ),
        key="s3/bucket_location",
        region="eu-west-1",
        client=client,
        operation="get_bucket_location",
        result_key="LocationConstraint",
        api_calls=("s3:GetBucketLocation",),
        Bucket="example",
    )
    recorder.write_index()

    record_path = tmp_path / "raw" / "s3" / "GetBucketLocation" / "eu-west-1-0001.json.gz"
    before = record_path.read_bytes()
    record = read_gzip_json(record_path)
    assert entry.status is CollectionStatus.access_denied
    assert record["status"] == "error"
    assert record["http_status"] == 403
    assert record["params"] == {"Bucket": "example"}
    assert record["error"] == {"code": "AccessDenied", "message": "denied"}
    index = json.loads((tmp_path / "raw" / "index.json").read_text(encoding="utf-8"))
    assert len(index) == 1
    recorder.write_index()
    assert record_path.read_bytes() == before


def test_raw_recorder_records_transport_error_under_operation(tmp_path, session):
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="9.9.9")
    client = session.client(
        "iam",
        region_name="us-east-1",
        endpoint_url="http://127.0.0.1:9",
        config=Config(connect_timeout=0.1, read_timeout=0.1, retries={"max_attempts": 1}),
    )
    _register_raw_recorder(client, "global", recorder, lambda: FIXED_TIME)

    entry = collect_call(
        CollectionContext(
            session=session,
            account_id="123456789012",
            regions=("eu-west-1",),
            clock=lambda: FIXED_TIME,
            raw_recorder=recorder,
        ),
        key="iam/account_summary",
        region="global",
        client=client,
        operation="get_account_summary",
        result_key="SummaryMap",
        api_calls=("iam:GetAccountSummary",),
    )
    recorder.write_index()

    record = read_gzip_json(tmp_path / "raw" / "iam" / "GetAccountSummary" / "global-0001.json.gz")
    assert entry.status is CollectionStatus.error
    assert record["operation"] == "GetAccountSummary"
    assert record["error"]["code"] in {"EndpointConnectionError", "ConnectionClosedError"}
    assert record["error"]["message"]


@pytest.mark.parametrize("path", ["http_error", "transport_error"])
def test_ecs_error_archives_preserve_projected_evidence_not_error_bodies(tmp_path, session, path):
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="9.9.9")
    client = session.client(
        "ecs", region_name="eu-west-1", config=Config(retries={"total_max_attempts": 1})
    )
    cluster = "arn:aws:ecs:eu-west-1:123456789012:cluster/compute"
    task = "arn:aws:ecs:eu-west-1:123456789012:task/compute/00000000000000000000000000000001"
    params = {"cluster": cluster, "tasks": [task]}
    marker = "UNRELATED_ERROR_VALUE_SENTINEL"
    allowed = {"clusterArn": cluster, "taskArn": task, "lastStatus": "RUNNING"}
    body = {
        "tasks": [{**allowed, "startedBy": marker}],
        "failures": [{"arn": task, "reason": marker, "detail": marker}],
    }
    payload = {
        **body,
        "Error": {"Code": "ServerException", "Message": marker},
        "ResponseMetadata": {"HTTPStatusCode": 500, "HTTPHeaders": {"unused": marker}},
    }
    if path == "http_error":

        def respond(**kwargs):
            return AWSResponse(None, 500, {}, None), payload

        client.meta.events.register("before-call.ecs.DescribeTasks", respond)
    else:

        def fail_before_send(**kwargs):
            raise ClientError(payload, "DescribeTasks")

        client.meta.events.register("before-send.ecs.DescribeTasks", fail_before_send)
    _register_raw_recorder(client, "eu-west-1", recorder, lambda: FIXED_TIME)
    with pytest.raises(ClientError):
        client.describe_tasks(**params)
    record = read_gzip_json(tmp_path / "raw/ecs/DescribeTasks/eu-west-1-0001.json.gz")
    assert record["response"] == {
        "tasks": [allowed],
        "failures": [{"arn": task, "reason": "UNKNOWN"}],
    }
    assert record["error"] == {"code": "ServerException"}
    assert record["http_status"] == 500 and record["status"] == "error"
    assert marker not in json.dumps(record)


@pytest.mark.parametrize("path", ["http_error", "transport_error", "inline_error"])
def test_ecs_definition_error_body_is_allowlisted_at_both_recorder_hooks(tmp_path, session, path):
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="9.9.9")
    client = session.client(
        "ecs", region_name="eu-west-1", config=Config(retries={"total_max_attempts": 1})
    )
    arn = "arn:aws:ecs:eu-west-1:123456789012:task-definition/jobs:4"
    role = "arn:aws:iam::123456789012:role/app"
    params = {"taskDefinition": arn}
    marker = "UNRELATED_DEFINITION_ERROR_SENTINEL"
    payload = {
        "taskDefinition": {
            "taskDefinitionArn": arn,
            "taskRoleArn": role,
            "executionRoleArn": {"invalid": marker},
            "containerDefinitions": [
                {"command": [marker], "environmentFiles": [{"value": marker}]}
            ],
        },
        "Error": {"Code": "ServerException", "Message": marker, "extra": marker},
        "ResponseMetadata": {"HTTPStatusCode": 500, "RetryAttempts": marker},
    }
    operation = "ecs.DescribeTaskDefinition"
    if path == "transport_error":

        def fail_before_send(**kwargs):
            raise ClientError(payload, "DescribeTaskDefinition")

        client.meta.events.register(f"before-send.{operation}", fail_before_send)
    else:

        def respond(**kwargs):
            return AWSResponse(None, 200 if path == "inline_error" else 500, {}, None), payload

        client.meta.events.register(f"before-call.{operation}", respond)
    _register_raw_recorder(client, "eu-west-1", recorder, lambda: FIXED_TIME)
    if path == "inline_error":
        client.describe_task_definition(**params)
    else:
        with pytest.raises(ClientError):
            client.describe_task_definition(**params)
    record = read_gzip_json(tmp_path / "raw/ecs/DescribeTaskDefinition/eu-west-1-0001.json.gz")
    assert record["params"] == params
    assert record["status"] == "error" and record["error"] == {"code": "ServerException"}
    assert record["response"] == {
        "taskDefinition": {
            "taskDefinitionArn": arn,
            "taskRoleArn": role,
            "executionRoleArn": None,
            "roleFieldsComplete": True,
        }
    }
    assert record["response_metadata"] == {"HTTPStatusCode": 500}
    assert record["attempts"] is None and marker not in json.dumps(record)


def test_run_collectors_sets_collector_name_on_raw_records(tmp_path, session):
    recorder = RawApiRecorder(tmp_path, clock=lambda: FIXED_TIME, version="9.9.9")
    client, stub = recorded_client(session, "iam", "global", recorder)
    stub.add_response("list_users", {"Users": []}, {})

    class FixedSession:
        def client(self, *args, **kwargs):
            return client

    ctx = CollectionContext(
        session=FixedSession(),
        account_id="123456789012",
        regions=("eu-west-1",),
        clock=lambda: FIXED_TIME,
        raw_recorder=recorder,
    )
    snapshot = run_collectors(ctx, (DirectCollector(),))
    recorder.write_index()

    assert len(snapshot.entries) == 1
    record = read_gzip_json(tmp_path / "raw" / "iam" / "ListUsers" / "global-0001.json.gz")
    assert record["collector"] == "iam"
