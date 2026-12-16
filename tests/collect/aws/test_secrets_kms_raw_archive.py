"""Secrets Manager and KMS raw archive: closed projections reach disk; dropped members never do.

Reads are served through botocore's real before-send hook and collected by the production
collectors inside take_snapshot. Expected kept members follow the evidence built in
collect/aws/secretsmanager.py, collect/aws/kms.py and the inventory secrets route.
"""

import gzip
import json

import boto3
import pytest

from drystone.audit import secrets_kms_archive as archive
from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws.inventory import RegionalInventoryCollector
from drystone.collect.aws.kms import KmsCollector
from drystone.collect.aws.secretsmanager import SecretsManagerCollector
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_public_storage import response
from tests.collect.conftest import FIXED_TIME

REGION = "us-east-1"
ACCOUNT = "123456789012"
SECRET_ARN = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:app-db-AbCdEf"
SECOND_ARN = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:second-XyZ123"  # gitleaks:allow
LAMBDA_ARN = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:rotate"
KMS_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/1a2b3c4d-0000-4000-8000-000000000001"
KEY_ID = "1a2b3c4d-0000-4000-8000-000000000001"
EPOCH = 1767225600  # 2026-01-01T00:00:00Z
ISO = "2026-01-01T00:00:00Z"
RESOURCE_POLICY = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "secretsmanager:*"}]}
)
KEY_POLICY = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "kms:*"}]}
)

# Synthetic values in members that the archive must drop. None may reach raw/ on disk.
LIST_ROLE_ARN = "dropped-list-secrets-rotation-role-marker"
DETAIL_DESCRIPTION = "dropped-describe-secret-description-marker"
DETAIL_TAG = "dropped-describe-secret-tag-marker"
POLICY_NAME = "dropped-resource-policy-name-marker"
KEY_DESCRIPTION = "dropped-describe-key-description-marker"
XKS_ID = "dropped-describe-key-xks-marker"
CUSTOM_STORE = "dropped-describe-key-custom-store-marker"
DROPPED = (
    LIST_ROLE_ARN, DETAIL_DESCRIPTION, DETAIL_TAG, POLICY_NAME, KEY_DESCRIPTION, XKS_ID,
    CUSTOM_STORE,
)  # fmt: skip

LIST_SECRETS_KEPT = {
    "ARN": SECRET_ARN,
    "Name": "app-db",
    "Description": "kept-list-description-marker",
    "KmsKeyId": KMS_ARN,
    "CreatedDate": ISO,
    "RotationEnabled": True,
    "Tags": [{"Key": "team", "Value": "payments"}],
}  # fmt: skip


class HookedSession:
    def __init__(self, session, reply):
        self._session = session
        self._reply = reply

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        if service_name not in SERVICES_UNDER_TEST:
            raise RuntimeError(f"{service_name} is not stubbed in this test")
        client = self._session.client(
            service_name, region_name=region_name, config=config, **kwargs
        )
        client.meta.events.register("before-send", self._reply)
        return client


SERVICES_UNDER_TEST = {"secretsmanager", "kms"}
REPLIES = {
    ("secretsmanager", "ListSecrets"): {
        "SecretList": [
            {**LIST_SECRETS_KEPT, "ExternalSecretRotationRoleArn": LIST_ROLE_ARN},
            {
                "ARN": SECOND_ARN,
                "Name": "second",
                "Description": "second-description",
                "KmsKeyId": KMS_ARN,
                "RotationRules": {"AutomaticallyAfterDays": 30},
                "RotationLambdaARN": LAMBDA_ARN,
                "PrimaryRegion": REGION,
            },
        ]
    },
    ("secretsmanager", "DescribeSecret"): {
        "ARN": SECRET_ARN,
        "Name": "app-db",
        "Description": DETAIL_DESCRIPTION,
        "Tags": [{"Key": "owner", "Value": DETAIL_TAG}],
        "RotationEnabled": True,
        "RotationRules": {"AutomaticallyAfterDays": 30},
        "RotationLambdaARN": LAMBDA_ARN,
        "LastRotatedDate": EPOCH,
        "NextRotationDate": EPOCH,
        "ReplicationStatus": [{"Region": "eu-west-1", "Status": "InSync"}],
        "CreatedDate": EPOCH,
        "OwningService": "secretsmanager",
    },
    ("secretsmanager", "GetResourcePolicy"): {
        "ARN": SECRET_ARN,
        "Name": POLICY_NAME,
        "ResourcePolicy": RESOURCE_POLICY,
    },
    ("kms", "ListKeys"): {"Keys": [{"KeyId": KEY_ID, "KeyArn": KMS_ARN}], "Truncated": False},
    ("kms", "DescribeKey"): {
        "KeyMetadata": {
            "KeyId": KEY_ID,
            "Arn": KMS_ARN,
            "KeyManager": "CUSTOMER",
            "KeyState": "Enabled",
            "Origin": "AWS_KMS",
            "KeySpec": "SYMMETRIC_DEFAULT",
            "CreationDate": EPOCH,
            "MultiRegion": False,
            "Enabled": True,
            "Description": KEY_DESCRIPTION,
            "XksKeyConfiguration": {"Id": XKS_ID},
            "CustomKeyStoreId": CUSTOM_STORE,
        }
    },
    ("kms", "GetKeyRotationStatus"): {"KeyRotationEnabled": True, "RotationPeriodInDays": 365},
    ("kms", "ListKeyPolicies"): {"PolicyNames": ["default"], "Truncated": False},
    ("kms", "GetKeyPolicy"): {"KeyId": KEY_ID, "PolicyName": "default", "Policy": KEY_POLICY},
    ("kms", "ListGrants"): {
        "Grants": [
            {
                "KeyId": KEY_ID,
                "GrantId": "grant-1",
                "Name": "payments-reader",
                "GranteePrincipal": f"arn:aws:iam::{ACCOUNT}:role/reader",
                "Operations": ["Decrypt"],
                "Constraints": {"EncryptionContextSubset": {"app": "payments"}},
                "CreationDate": ISO,
            }
        ],
        "Truncated": False,
    },
}
EXPECTED_KEPT = {
    ("secretsmanager", "ListSecrets"): {
        "SecretList": [
            LIST_SECRETS_KEPT,
            {
                "ARN": SECOND_ARN,
                "Name": "second",
                "Description": "second-description",
                "KmsKeyId": KMS_ARN,
                "RotationRules": {"AutomaticallyAfterDays": 30},
                "RotationLambdaARN": LAMBDA_ARN,
                "PrimaryRegion": REGION,
            },
        ]
    },  # fmt: skip
    ("secretsmanager", "DescribeSecret"): {
        "RotationEnabled": True,
        "RotationRules": {"AutomaticallyAfterDays": 30},
        "RotationLambdaARN": LAMBDA_ARN,
        "LastRotatedDate": ISO,
        "NextRotationDate": ISO,
        "ReplicationStatus": [{"Region": "eu-west-1", "Status": "InSync"}],
    },
    ("secretsmanager", "GetResourcePolicy"): {"ResourcePolicy": RESOURCE_POLICY},
    ("kms", "DescribeKey"): {
        "KeyMetadata": {
            "KeyId": KEY_ID,
            "Arn": KMS_ARN,
            "KeyManager": "CUSTOMER",
            "KeyState": "Enabled",
            "Origin": "AWS_KMS",
            "KeySpec": "SYMMETRIC_DEFAULT",
            "CreationDate": ISO,
            "MultiRegion": False,
        }
    },
    ("kms", "GetKeyPolicy"): {"Policy": KEY_POLICY},
    ("kms", "ListGrants"): {"Grants": REPLIES[("kms", "ListGrants")]["Grants"]},
}
EXPECTED_PARAMS = {
    ("secretsmanager", "DescribeSecret"): {"SecretId": SECRET_ARN},
    ("secretsmanager", "GetResourcePolicy"): {"SecretId": SECRET_ARN},
    ("kms", "DescribeKey"): {"KeyId": KEY_ID},
    ("kms", "GetKeyPolicy"): {"KeyId": KEY_ID, "PolicyName": "default"},
    ("kms", "ListGrants"): {"KeyId": KEY_ID},
}


def _reply_for(seen):
    def reply(request, event_name, **_):
        service = event_name.split(".")[1].replace("-", "")
        operation = event_name.rsplit(".", 1)[-1]
        seen.append((service, operation))
        if (service, operation) == ("secretsmanager", "GetResourcePolicy") and b"second" in (
            request.body
        ):
            return response(request, json.dumps({"ARN": SECOND_ARN, "Name": "second"}))
        if (service, operation) in REPLIES:
            return response(request, json.dumps(REPLIES[(service, operation)]))
        denial = {"__type": "AccessDeniedException", "message": "denied"}
        return response(request, json.dumps(denial), 400)

    return reply


def _records(root):
    found = {}
    for path in sorted((root / "raw").rglob("*.json.gz")):
        raw = gzip.decompress(path.read_bytes()).decode()
        record = json.loads(raw)
        found.setdefault((record["service"], record["operation"]), []).append((record, raw))
    return found


def _snapshot(tmp_path, session, collectors, seen):
    ctx = CollectionContext(
        session=HookedSession(session, _reply_for(seen)),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    return root


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory):
    session = boto3.Session(
        region_name=REGION, aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    seen = []
    root = _snapshot(
        tmp_path_factory.mktemp("secrets_kms"),
        session,
        [SecretsManagerCollector(), KmsCollector()],
        seen,
    )
    return root, seen


def test_no_dropped_member_reaches_the_raw_archive(snapshot):
    root, seen = snapshot
    assert {("kms", "DescribeKey"), ("secretsmanager", "DescribeSecret")} <= set(seen)
    raw_text = "\n".join(raw for entries in _records(root).values() for _, raw in entries)
    for marker in DROPPED:
        assert marker not in raw_text, marker


@pytest.mark.parametrize("route", sorted(EXPECTED_KEPT))
def test_kept_members_are_exactly_the_evidence_members(snapshot, route):
    root, _ = snapshot
    (record, _), *others = [
        entry
        for entry in _records(root)[route]
        if entry[0]["params"] == EXPECTED_PARAMS.get(route, {})
    ]
    assert not others
    assert record["status"] == "success"
    assert record["response"] == EXPECTED_KEPT[route]
    assert record["params"] == EXPECTED_PARAMS.get(route, {})
    assert record["response_metadata"] == {}


def test_absent_resource_policy_is_an_empty_record(snapshot):
    root, _ = snapshot
    records = _records(root)[("secretsmanager", "GetResourcePolicy")]
    responses = sorted((record["params"]["SecretId"], record["response"]) for record, _ in records)
    assert responses == [(SECRET_ARN, {"ResourcePolicy": RESOURCE_POLICY}), (SECOND_ARN, {})]


def test_inventory_secrets_route_keeps_only_name_and_arn(tmp_path, session):
    seen = []
    reply = _reply_for(seen)

    class InventorySession(HookedSession):
        pass

    ctx = CollectionContext(
        session=InventorySession(session, reply),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=[RegionalInventoryCollector()])
    root = tmp_path / "snapshots" / result.name
    ((record, raw),) = _records(root)[("secretsmanager", "ListSecrets")]
    assert record["collector"] == "inventory"
    assert record["response"] == {
        "SecretList": [
            {"ARN": SECRET_ARN, "Name": "app-db"},
            {"ARN": SECOND_ARN, "Name": "second"},
        ]
    }
    assert LIST_ROLE_ARN not in raw and "kept-list-description-marker" not in raw


def test_access_denied_is_archived_as_a_code_only(tmp_path, session):
    seen = []

    def reply(request, event_name, **_):
        seen.append(event_name)
        denial = {"__type": "AccessDeniedException", "message": DETAIL_DESCRIPTION}
        return response(request, json.dumps(denial), 400)

    ctx = CollectionContext(
        session=HookedSession(session, reply),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=[SecretsManagerCollector()])
    root = tmp_path / "snapshots" / result.name
    ((record, raw),) = _records(root)[("secretsmanager", "ListSecrets")]
    assert record["status"] == "error"
    assert record["response"] is None
    assert record["error"] == {"code": aws_error_code("AccessDeniedException")}
    assert DETAIL_DESCRIPTION not in raw


def test_projections_are_pinned_to_the_collector_fields():
    from drystone.collect.aws.secretsmanager import _DETAIL_FIELDS, _INVENTORY_FIELDS

    assert set(archive.SECRET_LIST_FIELDS) == {"ARN", "Name", *_INVENTORY_FIELDS}
    assert set(archive.SECRET_DETAIL_FIELDS) <= set(_DETAIL_FIELDS)
    assert set(archive.KEY_FIELDS) == {
        "KeyId", "Arn", "KeyManager", "KeyState", "Origin", "KeySpec",
        "CreationDate", "ExpirationModel", "ValidTo", "MultiRegion",
    }  # fmt: skip
    assert archive.INVENTORY_SECRET_FIELDS == ("Name", "ARN")


@pytest.mark.parametrize(
    ("collector", "operation", "body", "status", "kept"),
    [
        ("kms", "GetKeyPolicy", {"Policy": 7}, "success", {"Policy": 7}),
        ("kms", "ListGrants", {"Grants": "x"}, "partial", None),
        ("kms", "DescribeKey", {"KeyMetadata": ["x"]}, "partial", None),
        ("secretsmanager", "ListSecrets", {"SecretList": [None]}, "partial", None),
    ],
)
def test_malformed_and_odd_replies_follow_the_partial_contract(
    collector, operation, body, status, kept
):
    params, out, error, outcome = archive.project_archive(
        collector, operation, params={}, response=body, error=None, http_status=200
    )
    assert (outcome, out, error) == (status, kept, None)
