"""Tests for the global IAM collector (botocore Stubber only, no network)."""

import json
import urllib.parse

from drystone.collect.aws.iam import (
    GAAD_FILTER,
    GAAD_RESULT_KEYS,
    IamCollector,
    PolicyDocumentDecodeError,
    decode_policy_document,
)
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus, EvidenceEntry

from ..conftest import FIXED_TIME, stubbed_client

ACCOUNT = "123456789012"

INLINE_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}
TRUST_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}}],
}
ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


class FixedClientSession:
    """Session stand-in whose client() always returns the pre-stubbed client."""

    def __init__(self, client):
        self._client = client

    def client(self, *args, **kwargs):
        return self._client


def make_ctx(client, clock=lambda: FIXED_TIME):
    return CollectionContext(
        session=FixedClientSession(client),
        account_id=ACCOUNT,
        partition="aws",
        regions=(),
        clock=clock,
    )


def enc(doc):
    return urllib.parse.quote(json.dumps(doc), safe="")


def thaw(value):
    """Recursively convert EvidenceEntry's frozen mappingproxy/tuple back to plain data."""
    from collections.abc import Mapping

    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw(item) for item in value]
    return value


def user_detail(name="alice", policy_doc=None):
    entry = {
        "Path": "/",
        "UserName": name,
        "UserId": f"AIDAQZVGXEXAMPLE{name}000",
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "CreateDate": "2026-01-01T00:00:00+00:00",
    }
    if policy_doc is not None:
        entry["UserPolicyList"] = [{"PolicyName": "inline", "PolicyDocument": policy_doc}]
    return entry


def role_detail(attached=(), trust_doc=None):
    entry = {
        "Path": "/",
        "RoleName": "app-role",
        "RoleId": "AROAQZVGXEXAMPLEROLE",
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/app-role",
        "CreateDate": "2026-01-01T00:00:00+00:00",
        "AttachedManagedPolicies": list(attached),
    }
    if trust_doc is not None:
        entry["AssumeRolePolicyDocument"] = trust_doc
    return entry


AWS_ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
CUSTOM_ARN = f"arn:aws:iam::{ACCOUNT}:policy/custom"

CREDENTIAL_REPORT_CSV = (
    "user,arn,password_enabled,mfa_active,access_key_1_active,access_key_2_active\n"
    f"<root_account>,arn:aws:iam::{ACCOUNT}:root,true,true,false,false\n"
    f"alice,arn:aws:iam::{ACCOUNT}:user/alice,true,false,true,false\n"
)


def stub_gaad_empty(stub):
    stub.add_response(
        "get_account_authorization_details",
        {"UserDetailList": [], "IsTruncated": False},
        {"Filter": GAAD_FILTER},
    )


def stub_extra_keys_empty(stub):
    """Empty responses for the C2 keys that derive from an empty GAAD."""
    stub.add_response("list_saml_providers", {"SAMLProviderList": []}, {})
    stub.add_response("list_open_id_connect_providers", {"OpenIDConnectProviderList": []}, {})
    stub.add_response(
        "list_virtual_mfa_devices",
        {"VirtualMFADevices": [], "IsTruncated": False},
        {"AssignmentStatus": "Any"},
    )
    stub.add_response("list_roles", {"Roles": [], "IsTruncated": False}, {})


def stub_simple_calls(stub, *, password_policy=True, org_denied=False):
    if password_policy:
        stub.add_response(
            "get_account_password_policy",
            {
                "PasswordPolicy": {
                    "MinimumPasswordLength": 14,
                    "RequireSymbols": True,
                }
            },
            {},
        )
    else:
        stub.add_client_error(
            "get_account_password_policy",
            service_error_code="NoSuchEntity",
            service_message="The account policy does not exist.",
            http_status_code=404,
        )
    stub.add_response("get_account_summary", {"SummaryMap": {"AccountMFAEnabled": 1}}, {})
    if org_denied:
        stub.add_client_error(
            "list_organizations_features",
            service_error_code="AccessDenied",
            service_message="not authorized as member",
            http_status_code=403,
        )
    else:
        stub.add_response(
            "list_organizations_features",
            {"OrganizationId": "o-abc123", "EnabledFeatures": ["ROOT_CREDENTIALS_MANAGEMENT"]},
            {},
        )


def collected_by_key(entries, key):
    return next(e for e in entries if e.key == key)


class TestUnitHelpers:
    def test_decode_policy_document_accepts_url_encoded_json(self):
        assert decode_policy_document(enc(INLINE_DOC)) == INLINE_DOC

    def test_decode_policy_document_preserves_literal_percent_escapes(self):
        document = {"Statement": [{"Resource": "arn:aws:s3:::bucket/%22%41"}]}
        raw = json.dumps(document)
        assert decode_policy_document(raw) == document

    def test_decode_policy_document_rejects_garbage(self):
        try:
            decode_policy_document("%7Bnot-json", path="$.x")
        except PolicyDocumentDecodeError as exc:
            assert "$.x" in str(exc)
        else:  # pragma: no cover - fail path
            raise AssertionError("expected PolicyDocumentDecodeError")

    def test_decode_rejects_non_object_document(self):
        try:
            decode_policy_document(enc([1, 2]))
        except PolicyDocumentDecodeError:
            return
        raise AssertionError("expected PolicyDocumentDecodeError")


class TestAuthorizationDetails:
    def test_pagination_merges_all_result_keys(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [user_detail(policy_doc=enc(INLINE_DOC))],
                "IsTruncated": True,
                "Marker": "m1",
            },
            {"Filter": GAAD_FILTER},
        )
        stub.add_response(
            "get_account_authorization_details",
            {
                "GroupDetailList": [{"GroupName": "devs", "Arn": "arn:aws:iam::x:group/devs"}],
                "RoleDetailList": [role_detail(trust_doc=enc(TRUST_DOC))],
                "Policies": [{"Arn": CUSTOM_ARN, "PolicyName": "custom"}],
                "IsTruncated": False,
            },
            {"Marker": "m1", "Filter": GAAD_FILTER},
        )

        entry = IamCollector()._authorization_details(ctx, client)
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert entry.data["UserDetailList"]
        assert len(entry.data["GroupDetailList"]) == 1
        assert len(entry.data["RoleDetailList"]) == 1
        assert len(entry.data["Policies"]) == 1
        # Documents are stored DECODED as JSON objects.
        stored = entry.data["UserDetailList"][0]["UserPolicyList"][0]["PolicyDocument"]
        assert thaw(stored) == INLINE_DOC
        trust = entry.data["RoleDetailList"][0]["AssumeRolePolicyDocument"]
        assert thaw(trust)["Statement"][0]["Principal"]["AWS"].endswith(":root")

    def test_empty_gaad_is_valid_collected(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub_gaad_empty(stub)
        entry = IamCollector()._authorization_details(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert [list(entry.data[k]) for k in GAAD_RESULT_KEYS] == [[]] * 4

    def test_multi_paginator_rejects_non_list_output(self, session, ctx):
        class Paginator:
            def paginate(self, **params):
                return iter([{"UserDetailList": {}, "IsTruncated": False}])

        class Client:
            def get_paginator(self, operation):
                return Paginator()

        entry = IamCollector()._authorization_details(ctx, Client())
        assert entry.status is CollectionStatus.error
        assert entry.data is None

    def test_undecodable_document_fails_whole_entry(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [user_detail(policy_doc="%7Bbroken-json")],
                "IsTruncated": False,
            },
            {"Filter": GAAD_FILTER},
        )
        entry = IamCollector()._authorization_details(ctx, client)
        assert entry.status is CollectionStatus.error
        assert entry.data is None  # no partial data
        assert entry.error_code == "PolicyDocumentDecodeError"


class TestCredentialReport:
    def test_started_then_complete_with_fake_sleep(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("generate_credential_report", {"State": "STARTED"}, {})
        stub.add_response(
            "generate_credential_report", {"State": "COMPLETE", "Description": "ok"}, {}
        )
        stub.add_response(
            "get_credential_report",
            {
                "Content": CREDENTIAL_REPORT_CSV.encode(),
                "ReportFormat": "text/csv",
                "GeneratedTime": "2026-10-08T12:00:00+00:00",
            },
            {},
        )
        sleeps = []
        entry = IamCollector(sleep=sleeps.append)._credential_report(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert sleeps == [2.0]  # one bounded wait between attempts
        root = collected_row(entry.data, "<root_account>")
        assert root["mfa_active"] == "true"
        assert root["password_enabled"] == "true"
        # AWS returns every value as a string.
        assert all(isinstance(value, str) for row in entry.data for value in row.values())

    def test_empty_and_garbage_reports_fail_but_header_only_is_valid(self, session, ctx):
        for content in (b"", b"not,a,credential,report\nvalue,1,2,3,4"):
            client, stub = stubbed_client(session, "iam")
            stub.add_response("generate_credential_report", {"State": "COMPLETE"}, {})
            stub.add_response("get_credential_report", {"Content": content}, {})
            entry = IamCollector()._credential_report(ctx, client)
            assert entry.status is CollectionStatus.error
            assert entry.data is None

        client, stub = stubbed_client(session, "iam")
        stub.add_response("generate_credential_report", {"State": "COMPLETE"}, {})
        stub.add_response("get_credential_report", {"Content": b"user,arn\n"}, {})
        entry = IamCollector()._credential_report(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert tuple(entry.data) == ()

    def test_timeout_after_bounded_attempts(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        for _ in range(3):
            stub.add_response("generate_credential_report", {"State": "STARTED"}, {})
        sleeps = []
        entry = IamCollector(
            sleep=sleeps.append, max_report_attempts=3, report_interval_seconds=0.5
        )._credential_report(ctx, client)
        assert entry.status is CollectionStatus.error
        assert entry.data is None
        assert entry.error_code == "CredentialReportTimeout"
        assert sleeps == [0.5, 0.5, 0.5]

    def test_report_not_present_regenerates_then_succeeds(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("generate_credential_report", {"State": "COMPLETE"}, {})
        stub.add_client_error(
            "get_credential_report",
            service_error_code="ReportNotPresent",
            service_message="no report",
            http_status_code=404,
        )
        stub.add_response("generate_credential_report", {"State": "COMPLETE"}, {})
        stub.add_response(
            "get_credential_report",
            {"Content": CREDENTIAL_REPORT_CSV.encode(), "ReportFormat": "text/csv"},
            {},
        )
        sleeps = []
        entry = IamCollector(sleep=sleeps.append)._credential_report(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert len(sleeps) == 1

    def test_access_denied_is_classified(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "generate_credential_report",
            service_error_code="AccessDenied",
            service_message="denied",
            http_status_code=403,
        )
        entry = IamCollector()._credential_report(ctx, client)
        assert entry.status is CollectionStatus.access_denied
        assert entry.error_code == "AccessDenied"


def collected_row(rows, user):
    return next(dict(row) for row in rows if row["user"] == user)


class TestPasswordPolicy:
    def test_configured_true_with_policy(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "get_account_password_policy",
            {"PasswordPolicy": {"MinimumPasswordLength": 14}},
            {},
        )
        entry = IamCollector()._password_policy(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert dict(entry.data) == {"configured": True, "policy": {"MinimumPasswordLength": 14}}

    def test_no_such_entity_is_collected_not_configured(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "get_account_password_policy",
            service_error_code="NoSuchEntity",
            service_message="The account policy does not exist.",
            http_status_code=404,
        )
        entry = IamCollector()._password_policy(ctx, client)
        assert entry.status is CollectionStatus.collected  # REAL state, not an error
        assert dict(entry.data) == {"configured": False}
        assert entry.error_code is None

    def test_missing_password_policy_payload_fails_only_that_key(self, session, ctx, monkeypatch):
        client, _ = stubbed_client(session, "iam")
        monkeypatch.setattr(client, "get_account_password_policy", lambda: {})
        entry = IamCollector()._password_policy(ctx, client)
        assert entry.status is CollectionStatus.error
        assert entry.data is None
        assert entry.error_code == "KeyError"

    def test_other_errors_classified(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "get_account_password_policy",
            service_error_code="AccessDenied",
            service_message="denied",
            http_status_code=403,
        )
        entry = IamCollector()._password_policy(ctx, client)
        assert entry.status is CollectionStatus.access_denied


class TestSimpleKeys:
    def test_account_summary_stores_summary_map(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("get_account_summary", {"SummaryMap": {"Users": 2}}, {})
        entry = IamCollector()._account_summary(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert dict(entry.data) == {"Users": 2}

    def test_organizations_features_enabled(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_organizations_features",
            {"OrganizationId": "o-1", "EnabledFeatures": ["ROOT_CREDENTIALS_MANAGEMENT"]},
            {},
        )
        entry = IamCollector()._organizations_features(ctx, client)
        assert list(entry.data) == ["ROOT_CREDENTIALS_MANAGEMENT"]

    def test_organizations_features_member_access_denied_is_classified(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_organizations_features",
            service_error_code="AccessDenied",
            service_message="member account",
            http_status_code=403,
        )
        entry = IamCollector()._organizations_features(ctx, client)
        assert entry.status is CollectionStatus.access_denied

    def test_organizations_features_organization_not_found_is_collected_no_org(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_organizations_features",
            service_error_code="OrganizationNotFoundException",
            service_message="not in an organization",
            http_status_code=400,
        )
        entry = IamCollector()._organizations_features(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert dict(entry.data) == {"organization_id": None, "enabled_features": ()}

    def test_organizations_features_unexpected_error_remains_error(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_organizations_features",
            service_error_code="InternalError",
            service_message="unknown failure",
            http_status_code=500,
        )
        entry = IamCollector()._organizations_features(ctx, client)
        assert entry.status is CollectionStatus.error

    def test_organizations_features_service_access_not_enabled_is_service_disabled(
        self, session, ctx
    ):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_organizations_features",
            service_error_code="ServiceAccessNotEnabledException",
            service_message="Trusted Access for IAM not enabled by organization of input account",
            http_status_code=400,
        )
        entry = IamCollector()._organizations_features(ctx, client)
        assert entry.status is CollectionStatus.service_disabled
        assert entry.error_code == "ServiceAccessNotEnabledException"


class TestManagedPolicyDocuments:
    def auth_entry(self, attached):
        return EvidenceEntry(
            key="iam/authorization_details",
            region="global",
            status=CollectionStatus.collected,
            data={"RoleDetailList": [role_detail(attached=attached)]},
            api_calls=("iam:GetAccountAuthorizationDetails",),
            collected_at=FIXED_TIME,
        )

    def test_only_attached_aws_managed_arns_are_fetched(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "get_policy",
            {"Policy": {"Arn": AWS_ADMIN_ARN, "DefaultVersionId": "v7"}},
            {"PolicyArn": AWS_ADMIN_ARN},
        )
        stub.add_response(
            "get_policy_version",
            {
                "PolicyVersion": {
                    "Document": enc(ADMIN_DOC),
                    "VersionId": "v7",
                    "IsDefaultVersion": True,
                }
            },
            {"PolicyArn": AWS_ADMIN_ARN, "VersionId": "v7"},
        )
        entry = IamCollector()._managed_policy_documents(
            ctx, client, self.auth_entry([{"PolicyArn": AWS_ADMIN_ARN}, {"PolicyArn": CUSTOM_ARN}])
        )
        stub.assert_no_pending_responses()  # the customer-managed ARN was NOT fetched
        assert entry.status is CollectionStatus.collected
        assert len(entry.data) == 1
        doc = entry.data[0]
        assert thaw(doc["Document"]) == ADMIN_DOC
        assert doc["Arn"] == AWS_ADMIN_ARN
        assert doc["DefaultVersionId"] == "v7"

    def test_no_attached_managed_policies_yields_empty_collected(self, session, ctx):
        client, _ = stubbed_client(session, "iam")
        entry = IamCollector()._managed_policy_documents(ctx, client, self.auth_entry([]))
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == []

    def test_dependency_not_collected(self, session, ctx):
        client, _ = stubbed_client(session, "iam")
        failed = EvidenceEntry(
            key="iam/authorization_details",
            region="global",
            status=CollectionStatus.access_denied,
            data=None,
            api_calls=("iam:GetAccountAuthorizationDetails",),
            error_code="AccessDenied",
            error_message="denied",
            collected_at=FIXED_TIME,
        )
        entry = IamCollector()._managed_policy_documents(ctx, client, failed)
        assert entry.status is CollectionStatus.error
        assert entry.error_code == "DependencyNotCollected"
        assert entry.data is None

    def test_any_per_policy_failure_fails_the_key(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "get_policy",
            {"Policy": {"Arn": AWS_ADMIN_ARN, "DefaultVersionId": "v7"}},
            {"PolicyArn": AWS_ADMIN_ARN},
        )
        stub.add_client_error(
            "get_policy_version",
            service_error_code="ServiceUnavailable",
            service_message="try later",
            http_status_code=503,
        )
        entry = IamCollector()._managed_policy_documents(
            ctx, client, self.auth_entry([{"PolicyArn": AWS_ADMIN_ARN}])
        )
        assert entry.status is CollectionStatus.error
        assert entry.data is None
        assert entry.error_code == "ServiceUnavailable"


class TestFullCollect:
    def test_access_denied_on_one_key_does_not_affect_the_others(self, session):
        client, stub = stubbed_client(session, "iam")
        stub_gaad_empty(stub)
        stub.add_response("generate_credential_report", {"State": "COMPLETE"}, {})
        stub.add_response("get_credential_report", {"Content": CREDENTIAL_REPORT_CSV.encode()}, {})
        stub_simple_calls(stub, password_policy=False, org_denied=True)
        stub_extra_keys_empty(stub)

        entries = list(IamCollector().collect(make_ctx(client)))
        by_key = {e.key: e for e in entries}
        assert len(entries) == len(IamCollector().produces) == 10
        assert by_key["iam/authorization_details"].status is CollectionStatus.collected
        assert by_key["iam/credential_report"].status is CollectionStatus.collected
        assert by_key["iam/managed_policy_documents"].status is CollectionStatus.collected
        assert by_key["iam/identity_providers"].status is CollectionStatus.collected
        assert by_key["iam/access_key_last_used"].status is CollectionStatus.collected
        assert list(by_key["iam/access_key_last_used"].data) == []
        assert by_key["iam/mfa_devices"].status is CollectionStatus.collected
        assert list(by_key["iam/mfa_devices"].data["virtual"]) == []
        assert dict(by_key["iam/mfa_devices"].data["by_user"]) == {}
        # Isolated real states / denials:
        assert dict(by_key["iam/password_policy"].data) == {"configured": False}
        assert by_key["iam/organizations_features"].status is CollectionStatus.access_denied
