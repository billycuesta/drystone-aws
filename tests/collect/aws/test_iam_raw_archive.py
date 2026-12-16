"""IAM raw archive: closed projections reach disk; dropped members never do.

Each operation is served through botocore's real before-send hook and collected by
IamCollector inside take_snapshot, so the recorder path is the production one. The
expected kept members follow the evidence built in collect/aws/iam.py.
"""

import base64
import gzip
import json
import urllib.parse
from collections.abc import Mapping
from xml.sax.saxutils import escape

import boto3
import pytest

from drystone.audit import iam_archive as archive
from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws.iam import IamCollector
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_public_storage import response
from tests.collect.conftest import FIXED_TIME

ACCOUNT = "123456789012"
USER = "alice"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/{USER}"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/app-role"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
SAML_ARN = f"arn:aws:iam::{ACCOUNT}:saml-provider/corp"
OIDC_ARN = f"arn:aws:iam::{ACCOUNT}:oidc-provider/idp.example.invalid"
SERIAL = f"arn:aws:iam::{ACCOUNT}:mfa/{USER}"
ACCESS_KEY_ID = "AKIAEXAMPLEKEY000001"
GENERATED = "2026-01-01T00:00:00Z"
TRUST_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}}],
}
ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
INLINE_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}
REPORT_CSV = (
    "user,arn,password_enabled,mfa_active,access_key_1_active,access_key_2_active,note\n"
    f"<root_account>,arn:aws:iam::{ACCOUNT}:root,true,true,false,false,\n"
    f"{USER},{USER_ARN},true,false,true,false,{{CSV}}\n"
)

# Synthetic values in members the archive must drop. Each one must be absent from every raw
# record, in plain or base64 form (blobs travel base64 encoded on the wire).
CSV_NOTE = "dropped-credential-report-csv-marker"
SEED = "dropped-virtual-mfa-seed-marker"
QR = "dropped-virtual-mfa-qr-marker"
SAML_XML = "dropped-saml-metadata-xml-marker"
SAML_UUID = "dropped-saml-provider-uuid-marker"
SAML_TAG = "dropped-saml-tag-marker"
OIDC_URL = "dropped-oidc-url-marker"
OIDC_CLIENT = "dropped-oidc-client-id-marker"
OIDC_TAG = "dropped-oidc-tag-marker"
ROLE_DESC = "dropped-role-description-marker"
ROLE_TAG = "dropped-role-tag-marker"
ROLE_TRUST = "dropped-role-trust-principal-marker"
POLICY_DESC = "dropped-managed-policy-description-marker"
POLICY_TAG = "dropped-managed-policy-tag-marker"
VIRTUAL_TAG = "dropped-virtual-mfa-tag-marker"
LAST_USED_USER = "dropped-access-key-last-used-user-marker"
DROPPED = (
    CSV_NOTE, SEED, QR, SAML_XML, SAML_UUID, SAML_TAG, OIDC_URL, OIDC_CLIENT, OIDC_TAG,
    ROLE_DESC, ROLE_TAG, ROLE_TRUST, POLICY_DESC, POLICY_TAG, VIRTUAL_TAG, LAST_USED_USER,
)  # fmt: skip


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def _enc(document):
    return urllib.parse.quote(json.dumps(document), safe="")


def _xml(value):
    if isinstance(value, Mapping):
        return "".join(f"<{key}>{_xml(item)}</{key}>" for key, item in value.items())
    if isinstance(value, list):
        return "".join(f"<member>{_xml(item)}</member>" for item in value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return escape(str(value))


def _result(operation, result):
    return (
        f"<{operation}Response><{operation}Result>{_xml(result)}</{operation}Result>"
        "<ResponseMetadata><RequestId>req-1</RequestId></ResponseMetadata>"
        f"</{operation}Response>"
    )


def _error(code, status=403):
    body = (
        f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
        "<Message>denied</Message></Error><RequestId>req-1</RequestId></ErrorResponse>"
    )
    return body, status


def _policy_version(document):
    return {"Document": _enc(document), "VersionId": "v1", "IsDefaultVersion": True}


AUTHORIZATION = {
    "UserDetailList": [
        {
            "Path": "/",
            "UserName": USER,
            "UserId": "AIDAEXAMPLEALICE",
            "Arn": USER_ARN,
            "CreateDate": GENERATED,
            "UserPolicyList": [{"PolicyName": "inline", "PolicyDocument": _enc(INLINE_DOC)}],
            "AttachedManagedPolicies": [
                {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}
            ],
        }
    ],
    "GroupDetailList": [],
    "RoleDetailList": [
        {
            "Path": "/",
            "RoleName": "app-role",
            "RoleId": "AROAEXAMPLEROLE",
            "Arn": ROLE_ARN,
            "CreateDate": GENERATED,
            "AssumeRolePolicyDocument": _enc(TRUST_DOC),
            "AttachedManagedPolicies": [],
        }
    ],
    "Policies": [
        {
            "PolicyName": "custom-read",
            "Arn": f"arn:aws:iam::{ACCOUNT}:policy/custom-read",
            "PolicyVersionList": [_policy_version(INLINE_DOC)],
        }
    ],
    "IsTruncated": False,
}

RESULTS = {
    "GenerateCredentialReport": {"State": "COMPLETE", "Description": "Report generated"},
    "GetCredentialReport": {
        "Content": _b64(REPORT_CSV.replace("{CSV}", CSV_NOTE)),
        "ReportFormat": "text/csv",
        "GeneratedTime": GENERATED,
    },
    "GetAccountAuthorizationDetails": AUTHORIZATION,
    "GetPolicy": {
        "Policy": {
            "PolicyName": "AdministratorAccess",
            "Arn": ADMIN_ARN,
            "DefaultVersionId": "v3",
            "Description": POLICY_DESC,
            "Tags": [{"Key": "owner", "Value": POLICY_TAG}],
        }
    },  # fmt: skip
    "GetPolicyVersion": {"PolicyVersion": _policy_version(ADMIN_DOC)},
    "ListSAMLProviders": {"SAMLProviderList": [{"Arn": SAML_ARN, "CreateDate": GENERATED}]},
    "GetSAMLProvider": {
        "SAMLMetadataDocument": SAML_XML,
        "SAMLProviderUUID": SAML_UUID,
        "CreateDate": GENERATED,
        "ValidUntil": "2036-01-01T00:00:00Z",
        "AssertionEncryptionMode": "Allowed",
        "PrivateKeyList": [{"KeyId": "k1", "Timestamp": GENERATED}],
        "Tags": [{"Key": "owner", "Value": SAML_TAG}],
    },
    "ListOpenIDConnectProviders": {"OpenIDConnectProviderList": [{"Arn": OIDC_ARN}]},
    "GetOpenIDConnectProvider": {
        "Url": OIDC_URL,
        "ClientIDList": [OIDC_CLIENT],
        "ThumbprintList": ["0" * 40],
        "CreateDate": GENERATED,
        "Tags": [{"Key": "owner", "Value": OIDC_TAG}],
    },
    "ListRoles": {
        "Roles": [
            {
                "Path": "/",
                "RoleName": "app-role",
                "RoleId": "AROAEXAMPLEROLE",
                "Arn": ROLE_ARN,
                "CreateDate": GENERATED,
                "MaxSessionDuration": 3600,
                "Description": ROLE_DESC,
                "AssumeRolePolicyDocument": _enc(
                    {"Statement": [{"Principal": {"AWS": ROLE_TRUST}}]}
                ),
                "Tags": [{"Key": "owner", "Value": ROLE_TAG}],
            }
        ],
        "IsTruncated": False,
    },
    "ListAccessKeys": {
        "AccessKeyMetadata": [
            {
                "UserName": USER,
                "AccessKeyId": ACCESS_KEY_ID,
                "Status": "Active",
                "CreateDate": "2026-01-02T00:00:00Z",
            }  # fmt: skip
        ],
        "IsTruncated": False,
    },
    "GetAccessKeyLastUsed": {
        "UserName": LAST_USED_USER,
        "AccessKeyLastUsed": {
            "LastUsedDate": "2026-02-01T00:00:00Z",
            "ServiceName": "s3",
            "Region": "us-east-1",
        },  # fmt: skip
    },
    "ListMFADevices": {
        "MFADevices": [
            {"UserName": USER, "SerialNumber": SERIAL, "EnableDate": "2026-01-03T00:00:00Z"}
        ],
        "IsTruncated": False,
    },
    "ListVirtualMFADevices": {
        "VirtualMFADevices": [
            {
                "SerialNumber": SERIAL,
                "Base32StringSeed": _b64(SEED),
                "QRCodePNG": _b64(QR),
                "EnableDate": "2026-01-03T00:00:00Z",
                "User": {
                    "Path": "/",
                    "UserName": USER,
                    "UserId": "AIDAEXAMPLEALICE",
                    "Arn": USER_ARN,
                    "CreateDate": GENERATED,
                },  # fmt: skip
                "Tags": [{"Key": "owner", "Value": VIRTUAL_TAG}],
            }
        ],
        "IsTruncated": False,
    },
}
ERRORS = {"GetAccountPasswordPolicy": ("NoSuchEntity", 404)}

EXPECTED_KEPT = {
    "GetCredentialReport": {"GeneratedTime": GENERATED, "ReportFormat": "text/csv"},
    "GetPolicy": {"Policy": {"DefaultVersionId": "v3"}},
    "GetPolicyVersion": {"PolicyVersion": {"Document": _enc(ADMIN_DOC)}},
    "GetSAMLProvider": {
        "CreateDate": GENERATED,
        "ValidUntil": "2036-01-01T00:00:00Z",
        "AssertionEncryptionMode": "Allowed",
    },
    "GetOpenIDConnectProvider": {"CreateDate": GENERATED},
    "ListRoles": {
        "Roles": [
            {
                "Arn": ROLE_ARN,
                "RoleName": "app-role",
                "Path": "/",
                "CreateDate": GENERATED,
                "MaxSessionDuration": 3600,
            }
        ]
    },
    "ListAccessKeys": {
        "AccessKeyMetadata": [
            {
                "UserName": USER,
                "AccessKeyId": ACCESS_KEY_ID,
                "Status": "Active",
                "CreateDate": "2026-01-02T00:00:00Z",
            }  # fmt: skip
        ]
    },
    "GetAccessKeyLastUsed": {
        "AccessKeyLastUsed": {
            "LastUsedDate": "2026-02-01T00:00:00Z",
            "ServiceName": "s3",
            "Region": "us-east-1",
        }  # fmt: skip
    },
    "ListMFADevices": {
        "MFADevices": [
            {"UserName": USER, "SerialNumber": SERIAL, "EnableDate": "2026-01-03T00:00:00Z"}
        ]
    },
    "ListVirtualMFADevices": {
        "VirtualMFADevices": [
            {
                "User": {
                    "Path": "/",
                    "UserName": USER,
                    "UserId": "AIDAEXAMPLEALICE",
                    "Arn": USER_ARN,
                    "CreateDate": GENERATED,
                },  # fmt: skip
                "SerialNumber": SERIAL,
                "EnableDate": "2026-01-03T00:00:00Z",
            }
        ]
    },
}
EXPECTED_PARAMS = {
    "GetPolicy": {"PolicyArn": ADMIN_ARN},
    "GetPolicyVersion": {"PolicyArn": ADMIN_ARN, "VersionId": "v3"},
    "GetSAMLProvider": {"SAMLProviderArn": SAML_ARN},
    "GetOpenIDConnectProvider": {"OpenIDConnectProviderArn": OIDC_ARN},
    "ListAccessKeys": {"UserName": USER},
    "GetAccessKeyLastUsed": {"AccessKeyId": ACCESS_KEY_ID},
    "ListMFADevices": {"UserName": USER},
}


class HookedSession:
    """boto3 session whose clients answer every call from RESULTS, ERRORS or a denial."""

    def __init__(self, session, reply):
        self._session = session
        self._reply = reply

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        client = self._session.client(
            service_name, region_name=region_name, config=config, **kwargs
        )
        client.meta.events.register("before-send", self._reply)
        return client


def _snapshot(tmp_path, session, seen):
    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        seen.append(operation)
        if operation in ERRORS:
            code, status = ERRORS[operation]
            return response(request, *_error(code, 404))
        if operation in RESULTS:
            return response(request, _result(operation, RESULTS[operation]))
        return response(request, *_error("AccessDenied"))

    ctx = CollectionContext(
        session=HookedSession(session, reply),
        account_id=ACCOUNT,
        partition="aws",
        regions=(),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=[IamCollector(sleep=lambda _: None)])
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    return root


def _records(root):
    """Every raw record of the snapshot, decompressed: {operation: [record, ...]}."""
    found = {}
    for path in sorted((root / "raw").rglob("*.json.gz")):
        raw = gzip.decompress(path.read_bytes()).decode()
        record = json.loads(raw)
        found.setdefault(record["operation"], []).append((record, raw))
    return found


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory):
    session = boto3.Session(
        region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    seen = []
    root = _snapshot(tmp_path_factory.mktemp("iam"), session, seen)
    return root, seen


def test_no_dropped_member_reaches_the_raw_archive(snapshot):
    root, seen = snapshot
    assert {"GetCredentialReport", "ListVirtualMFADevices", "GetSAMLProvider"} <= set(seen)
    raw_text = "\n".join(raw for entries in _records(root).values() for _, raw in entries)
    for marker in DROPPED:
        assert marker not in raw_text, marker
        assert _b64(marker) not in raw_text, marker


def test_no_virtual_mfa_secret_reaches_the_snapshot_evidence(snapshot):
    root, _ = snapshot
    blobs = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        data = path.read_bytes()
        blobs.append(data)
        if path.suffix == ".gz":
            blobs.append(gzip.decompress(data))
    text = b"\n".join(blobs).decode("utf-8", "replace")
    assert SERIAL in text  # the MFA evidence was written, so the scan is meaningful
    for marker in (SEED, QR, VIRTUAL_TAG):
        assert marker not in text, marker
        assert _b64(marker) not in text, marker


@pytest.mark.parametrize("operation", sorted(EXPECTED_KEPT))
def test_kept_members_are_exactly_the_evidence_members(snapshot, operation):
    root, _ = snapshot
    ((record, _),) = _records(root)[operation]
    assert record["status"] == "success"
    assert record["response"] == EXPECTED_KEPT[operation]
    assert record["params"] == EXPECTED_PARAMS.get(operation, {})
    assert record["response_metadata"] == {}


def test_authorization_details_keep_whole_entries_and_policy_documents(snapshot):
    root, _ = snapshot
    ((record, _),) = _records(root)["GetAccountAuthorizationDetails"]
    assert record["status"] == "success"
    assert set(record["response"]) == set(archive.AUTHORIZATION_LISTS)
    assert record["response"]["UserDetailList"] == AUTHORIZATION["UserDetailList"]
    assert record["response"]["RoleDetailList"] == AUTHORIZATION["RoleDetailList"]
    assert record["response"]["Policies"] == AUTHORIZATION["Policies"]


def test_credential_report_content_is_never_archived(snapshot):
    root, _ = snapshot
    ((record, raw),) = _records(root)["GetCredentialReport"]
    assert "Content" not in record["response"] and "Content" not in raw
    assert CSV_NOTE not in raw and _b64(CSV_NOTE) not in raw


def test_access_denied_is_archived_as_a_code_only(tmp_path, session):
    seen = []

    def reply(request, event_name, **_):
        seen.append(event_name)
        return response(request, *_error("AccessDenied"))

    ctx = CollectionContext(
        session=HookedSession(session, reply),
        account_id=ACCOUNT,
        partition="aws",
        regions=(),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=[IamCollector(sleep=lambda _: None)])
    root = tmp_path / "snapshots" / result.name
    ((record, raw),) = _records(root)["ListRoles"]
    assert record["status"] == "error"
    assert record["response"] is None
    assert record["error"] == {"code": aws_error_code("AccessDenied")}
    assert "denied" not in raw


@pytest.mark.parametrize(
    ("status", "error", "response_body", "expected"),
    [
        (400, {"code": "AccessDenied"}, {"Roles": []}, ("error", aws_error_code("AccessDenied"))),
        (200, None, {"Error": {"Code": "Throttling"}}, ("error", aws_error_code("Throttling"))),
        (200, None, {"Roles": "malformed"}, ("partial", None)),
        (200, None, {"Roles": [{"RoleName": "r"}, "not-a-row"]}, ("partial", None)),
    ],
)
def test_errors_and_malformed_pages_map_like_the_other_projections(
    status, error, response_body, expected
):
    _, kept, error_out, outcome = archive.project_archive(
        "ListRoles", params={}, response=response_body, error=error, http_status=status
    )
    assert (outcome, (error_out or {}).get("code")) == expected
    assert kept is None


def test_every_projected_operation_has_a_projection():
    assert {operation for _, operation in archive.OPERATIONS} == set(archive._PROJECTIONS)


def test_identity_provider_projections_are_pinned_to_their_evidence_members():
    assert archive.SAML_FIELDS == ("CreateDate", "ValidUntil", "AssertionEncryptionMode")
    assert archive.OIDC_FIELDS == ("CreateDate",)
    assert archive.ROLE_FIELDS == ("Arn", "RoleName", "Path", "CreateDate", "MaxSessionDuration")
