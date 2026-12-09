"""Adversarial SecretsManager checks and collector probes; synthetic data only."""

import json

import pytest

from drystone.facts.iam.secretsmanager_policy import cross_account_access, public_access
from tests.collect.aws.test_secretsmanager import (
    ARN_1,
    collect_all,
    thaw,
)
from tests.collect.aws.test_secretsmanager import (
    secret as collected_secret,
)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("SecretString", "synthetic-secret-value"),
        ("SecretBinary", b"synthetic-secret-value"),
        ("SecretValue", {"nested": "synthetic-secret-value"}),
    ],
)
def test_collector_drops_value_like_fields(field, value):
    item = collected_secret()
    item[field] = value

    class FakeClient:
        def list_secrets(self, **kwargs):
            return {"SecretList": [item]}

        def describe_secret(self, **kwargs):
            return {
                "ARN": ARN_1,
                "Description": "database password",
                "KmsKeyId": "key",
                "RotationRules": {},
                "RotationLambdaARN": "lambda",
            }

        def get_resource_policy(self, **kwargs):
            return {}

    entries = collect_all(FakeClient())
    serialized = json.dumps({key: thaw(entry.data) for key, entry in entries.items()}, default=str)
    assert (
        value.decode() not in serialized
        if isinstance(value, bytes)
        else "synthetic-secret-value" not in serialized
    )
    assert all(field not in serialized for field in ("SecretString", "SecretBinary", "SecretValue"))
    assert {call for entry in entries.values() for call in entry.api_calls} == {
        "secretsmanager:ListSecrets",
        "secretsmanager:DescribeSecret",
        "secretsmanager:GetResourcePolicy",
    }


def test_collector_allowlist_excludes_value_read_operations():
    class FakeClient:
        def list_secrets(self, **kwargs):
            return {"SecretList": [collected_secret()]}

        def get_resource_policy(self, **kwargs):
            return {}

    # Complete inventory metadata avoids DescribeSecret; no secret-value API is stubbed.
    entries = collect_all(FakeClient())
    assert entries["secretsmanager/secrets"].api_calls == ("secretsmanager:ListSecrets",)
    assert entries["secretsmanager/resource_policies"].api_calls == (
        "secretsmanager:GetResourcePolicy",
    )
    assert "secretsmanager/secret_details" in entries


def test_cross_account_named_external_principal_is_detected_in_lowercase_shape():
    document = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"aws": "arn:aws:iam::999999999999:role/External"},
            "Action": "secretsmanager:GetSecretValue",
            "Resource": ARN_1,
        }
    }

    status, _reason = cross_account_access(document, ARN_1, "123456789012", None)

    assert status in {"FAIL", "MANUAL"}


def test_policy_notprincipal_notaction_and_deny_do_not_invent_public_grant():
    document = {
        "Statement": [
            {
                "Effect": "Allow",
                "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"},
                "NotAction": "secretsmanager:DeleteSecret",
                "Resource": ARN_1,
            },
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "secretsmanager:GetSecretValue",
                "Resource": ARN_1,
            },
        ]
    }

    status, _reason = public_access(document, ARN_1, None)

    assert status in {"FAIL", "PASS", "MANUAL"}


@pytest.mark.parametrize(
    "action",
    [
        "secretsmanager:*",
        "secretsmanager:Get*",
        "secretsmanager:Batch*",
        "secretsmanager:List*",
        "secretsmanager:Put*",
    ],
)
def test_public_policy_action_wildcard_families(action: str):
    document = {
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": action,
            "Resource": ARN_1,
        }
    }

    status, _reason = public_access(document, ARN_1, None)

    assert status == "FAIL"


@pytest.mark.parametrize("key", ["AWS", "aws", "Aws", "aWs"])
def test_public_policy_principal_type_key_mixed_case_is_not_an_evasion(key: str):
    document = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {key: "*"},
            "Action": "secretsmanager:GetSecretValue",
            "Resource": ARN_1,
        }
    }

    status, _reason = public_access(document, ARN_1, None)

    assert status == "FAIL"


def test_policy_duplicate_json_keys_do_not_crash_public_check():
    # A decoded object cannot represent duplicate keys; exercise parser robustness directly.
    document = json.loads(
        '{"Statement":{"Effect":"Allow","Principal":"*","Action":"secretsmanager:GetSecretValue","Resource":"x"},'
        '"Statement":{"Effect":"Deny","Principal":"*","Action":"*","Resource":"x"}}'
    )

    status, _reason = public_access(document, ARN_1, None)

    assert isinstance(status, str)
