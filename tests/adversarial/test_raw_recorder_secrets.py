"""Adversarial tests for raw API recorder secret handling."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest

from drystone.audit.raw import RawApiRecorder
from tests.collect.test_raw_recorder import recorded_client

NOW = datetime(2026, 10, 11, tzinfo=UTC)
ACCESS_KEY = "AKIAABCDEFGHIJKLMNOP"  # gitleaks:allow
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
SESSION_TOKEN = "FwoGZXIvYXdzE" * 10

SECRET_RETURNING_COLLECTOR_OPERATIONS = {
    "iam:GetCredentialReport": "collector persists decoded credential-report content as evidence",
}
NON_SECRET_RAW_OPERATIONS = {
    "accessanalyzer:ListAnalyzers",
    "iam:GetAccessKeyLastUsed",
    "iam:GetAccountPasswordPolicy",
    "iam:GetAccountSummary",
    "iam:GetOpenIDConnectProvider",
    "iam:GetPolicy",
    "iam:GetPolicyVersion",
    "iam:GetSAMLProvider",
    "iam:ListAccessKeys",
    "iam:ListMFADevices",
    "iam:ListOpenIDConnectProviders",
    "iam:ListRoles",
    "iam:ListSAMLProviders",
    "iam:ListVirtualMFADevices",
    "organizations:DescribeOrganization",
    "organizations:DescribePolicy",
    "organizations:ListParents",
    "organizations:ListPoliciesForTarget",
}


def _read_record(path: Path) -> dict[str, object]:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return json.load(handle)


def _raw_text(root: Path) -> str:
    chunks = []
    for path in sorted((root / "raw").rglob("*.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            chunks.append(handle.read())
    if (root / "raw" / "index.json").exists():
        chunks.append((root / "raw" / "index.json").read_text(encoding="utf-8"))
    return "\n".join(chunks)


def test_stubbed_before_call_flow_does_not_persist_credentials_or_headers(tmp_path: Path) -> None:
    session = boto3.Session(
        region_name="us-east-1",
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET_KEY,
        aws_session_token=SESSION_TOKEN,
    )
    recorder = RawApiRecorder(tmp_path, clock=lambda: NOW, version="9.9.9")
    client, stub = recorded_client(session, "iam", "global", recorder)
    stub.add_response(
        "get_account_summary",
        {"SummaryMap": {"Users": 1}, "ResponseMetadata": {"RequestId": "req-1"}},
        {},
    )

    client.get_account_summary()
    recorder.write_index()

    text = _raw_text(tmp_path)
    assert ACCESS_KEY not in text
    assert SECRET_KEY not in text
    assert SESSION_TOKEN not in text
    assert "Authorization" not in text
    assert "X-Amz-Security-Token" not in text
    record = _read_record(tmp_path / "raw" / "iam" / "GetAccountSummary" / "global-0001.json.gz")
    assert "headers" not in record
    assert "request_headers" not in record


@pytest.mark.parametrize(
    ("key", "value", "secret"),
    [
        ("Password", "CorrectHorseBatteryStaple1!", "CorrectHorseBatteryStaple1!"),
        ("SecretString", '{"password":"hunter2"}', "hunter2"),
    ],
)
def test_secret_looking_operation_params_are_not_persisted_unredacted(
    tmp_path: Path, key: str, value: str, secret: str
) -> None:
    recorder = RawApiRecorder(tmp_path, clock=lambda: NOW, version="9.9.9")
    recorder.capture(
        service="secretsmanager",
        operation="GetSecretValue",
        region="eu-west-1",
        client_region="eu-west-1",
        endpoint_url=None,
        params={key: value},
        started_at=NOW,
        finished_at=NOW,
        http_status=200,
        response_metadata={"RequestId": "req"},
        response={"Name": "safe"},
        error=None,
    )

    assert secret not in _raw_text(tmp_path)


@pytest.mark.parametrize(
    ("operation", "response", "secret"),
    [
        ("GetSecretValue", {"SecretString": '{"password":"hunter2"}'}, "hunter2"),
        ("CreateAccessKey", {"AccessKey": {"SecretAccessKey": SECRET_KEY}}, SECRET_KEY),
    ],
)
def test_secret_material_in_operation_responses_is_not_persisted_unredacted(
    tmp_path: Path, operation: str, response: dict[str, object], secret: str
) -> None:
    recorder = RawApiRecorder(tmp_path, clock=lambda: NOW, version="9.9.9")
    recorder.capture(
        service="iam",
        operation=operation,
        region="global",
        client_region="aws-global",
        endpoint_url=None,
        params={},
        started_at=NOW,
        finished_at=NOW,
        http_status=200,
        response_metadata={"RequestId": "req"},
        response=response,
        error=None,
    )

    assert secret not in _raw_text(tmp_path)


@pytest.mark.parametrize(
    "key",
    ["authorizationData", "authorizationToken", "token", "bearertoken", "apikey", "secretvalue"],
)
def test_generic_and_ecr_token_fields_are_redacted(tmp_path: Path, key: str) -> None:
    recorder = RawApiRecorder(tmp_path, clock=lambda: NOW, version="9.9.9")
    recorder.capture(
        service="ecr",
        operation="GetAuthorizationToken",
        region="global",
        client_region="aws-global",
        endpoint_url=None,
        params={},
        started_at=NOW,
        finished_at=NOW,
        http_status=200,
        response_metadata={},
        response={key: "TOPSECRET"},
        error=None,
    )
    assert "TOPSECRET" not in _raw_text(tmp_path)


def test_naive_recorder_timestamps_are_assumed_utc(tmp_path: Path) -> None:
    recorder = RawApiRecorder(tmp_path, clock=lambda: NOW, version="9.9.9")
    recorder.capture(
        service="ecr",
        operation="DescribeRepositories",
        region="us-east-1",
        client_region="us-east-1",
        endpoint_url=None,
        params={},
        started_at=datetime(2026, 10, 11, 12, 30),
        finished_at=datetime(2026, 10, 11, 12, 31),
        http_status=200,
        response_metadata={},
        response={},
        error=None,
    )
    record = _read_record(
        tmp_path / "raw" / "ecr" / "DescribeRepositories" / "us-east-1-0001.json.gz"
    )
    assert record["started_at"] == "2026-10-11T12:30:00Z"
    assert record["finished_at"] == "2026-10-11T12:31:00Z"


def test_collector_operation_secret_material_inventory_is_documented() -> None:
    assert "iam:GetCredentialReport" in SECRET_RETURNING_COLLECTOR_OPERATIONS
    assert "iam:CreateAccessKey" not in NON_SECRET_RAW_OPERATIONS
    assert "secretsmanager:GetSecretValue" not in NON_SECRET_RAW_OPERATIONS
