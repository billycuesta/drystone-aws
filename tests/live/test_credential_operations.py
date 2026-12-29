import json
import shlex
from types import SimpleNamespace

import pytest

import drystone.live as live
from drystone.live import AwsCommandError, parse_aws_command, run_aws


@pytest.mark.parametrize(
    "command",
    [
        "aws lakeformation get-data-access",
        "aws lightsail get-relational-database-master-user-password",
        "aws connect get-federation-token",
        "aws rolesanywhere create-session",
        "aws sso-oidc create-token-with-iam",
        "aws sso-oidc register-client",
        "aws transfer create-web-app-session",
        "aws cognito-idp admin-initiate-auth",
        "aws iam create-service-specific-credential",
        "aws ec2 get-password-data",
        "aws ec2 create-key-pair",
        "aws appstream create-streaming-url",
        "aws sts assume-root",
        "aws example get-credential-report",
        "aws example describe-sessions",
    ],
)
def test_credential_policy_refuses_operations_across_services(command):
    with pytest.raises(AwsCommandError, match="issues credentials"):
        parse_aws_command(command)


@pytest.mark.parametrize(
    "command",
    [
        "aws iam get-credential-report",
        "aws iam generate-credential-report",
        "aws iam get-account-password-policy",
        "aws iam get-access-key-last-used",
        "aws iam get-login-profile",
        "aws iam list-access-keys",
        "aws iam list-service-specific-credentials",
        "aws ssm describe-sessions --state Active",
        "aws sts get-caller-identity",
        "aws organizations describe-organization",
    ],
)
def test_credential_policy_allows_audit_metadata_and_catalog_reads(command):
    assert parse_aws_command(command) == tuple(shlex.split(command))


@pytest.mark.parametrize(
    "command",
    ["aws rolesanywhere create-session", ("aws", "rolesanywhere", "create-session")],
)
def test_runner_refuses_credential_operations_before_account_verification(tmp_path, command):
    with pytest.raises(AwsCommandError, match="issues credentials"):
        run_aws(
            tmp_path,
            SimpleNamespace(profile="audit"),
            command,
            verify_account=lambda: pytest.fail("must refuse before account verification"),
        )
    assert not (tmp_path / "live").exists()


def _fake_aws(tmp_path, monkeypatch, stdout, stderr=""):
    binary = tmp_path / "aws"
    binary.write_text(
        f"#!/bin/sh\nprintf '%s' {shlex.quote(stdout)}\nprintf '%s' {shlex.quote(stderr)} >&2\n"
    )
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))


def test_runner_masks_credential_fields_in_saved_response(tmp_path, monkeypatch):
    secrets = {
        "SecretAccessKey": "synthetic-key",
        "SessionToken": "synthetic-token",
        "Password": 'synthetic "password" with spaces',
    }
    stdout = json.dumps({"Items": [{"Name": "visible", **secrets}]})
    _fake_aws(tmp_path, monkeypatch, stdout, "AWS_SESSION_TOKEN=synthetic-stderr-token\n")
    result = run_aws(
        tmp_path,
        SimpleNamespace(profile="audit"),
        "aws ec2 describe-instances",
        verify_account=lambda: None,
    )
    assert result.outcome == "success"
    saved = json.loads((tmp_path / result.artifact_path).read_text())
    item = json.loads(saved["stdout"])["Items"][0]
    assert item["Name"] == "visible"
    for key in secrets:
        assert item[key].startswith("<secret:")
    assert "synthetic-" not in saved["stdout"]
    assert "synthetic-stderr-token" not in saved["stderr"]
    assert "<secret:" in saved["stderr"]


def test_runner_withholds_incomplete_json_with_partial_credential(tmp_path, monkeypatch):
    partial = '{"Password":"synthetic-fragment'
    _fake_aws(tmp_path, monkeypatch, partial + ' still more"}')
    monkeypatch.setattr(live, "STDOUT_CAP", len(partial))
    result = run_aws(
        tmp_path,
        SimpleNamespace(profile="audit"),
        "aws ec2 describe-instances",
        verify_account=lambda: None,
    )
    assert result.truncated
    saved = json.loads((tmp_path / result.artifact_path).read_text())
    assert "synthetic-fragment" not in saved["stdout"]
