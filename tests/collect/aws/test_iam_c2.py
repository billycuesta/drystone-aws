"""Tests for the C2 IAM keys: identity_providers, access_key_last_used, mfa_devices."""

from drystone.collect.aws.iam import IamCollector
from drystone.core.evidence import CollectionStatus, EvidenceEntry

from ..conftest import FIXED_TIME, stubbed_client

ACCOUNT = "123456789012"
SAML_ARN = f"arn:aws:iam::{ACCOUNT}:saml-provider/Federation"
OIDC_ARN = f"arn:aws:iam::{ACCOUNT}:oidc-provider/gitlab"

SAML_ROW = {
    "Arn": SAML_ARN,
    "CreateDate": "2026-01-01T00:00:00+00:00",
    "ValidUntil": "2026-12-31T00:00:00+00:00",
}
OIDC_ROW = {"Arn": OIDC_ARN}


def auth_with_users(*names):
    return EvidenceEntry(
        key="iam/authorization_details",
        region="global",
        status=CollectionStatus.collected,
        data={
            "UserDetailList": [
                {
                    "Path": "/",
                    "UserName": name,
                    "UserId": f"AIDAQZVGXEXAMPLE{name}0000000",
                    "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
                    "CreateDate": "2026-01-01T00:00:00+00:00",
                }
                for name in names
            ]
        },
        api_calls=("iam:GetAccountAuthorizationDetails",),
        collected_at=FIXED_TIME,
    )


AUTH_DENIED = EvidenceEntry(
    key="iam/authorization_details",
    region="global",
    status=CollectionStatus.access_denied,
    data=None,
    api_calls=("iam:GetAccountAuthorizationDetails",),
    error_code="AccessDenied",
    error_message="denied",
    collected_at=FIXED_TIME,
)


class TestIdentityProviders:
    def test_success_enriches_both_provider_types(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_saml_providers", {"SAMLProviderList": [SAML_ROW]}, {})
        stub.add_response(
            "get_saml_provider",
            {
                "SAMLMetadataDocument": "<xml/>" * 200,
                "SAMLProviderUUID": "SAMLPROVIDERUUID0000000001",
            },
            {"SAMLProviderArn": SAML_ARN},
        )
        stub.add_response(
            "list_open_id_connect_providers", {"OpenIDConnectProviderList": [OIDC_ROW]}, {}
        )
        stub.add_response(
            "get_open_id_connect_provider",
            {
                "Url": "gitlab.example.com",
                "ClientIDList": ["app-1"],
                "ThumbprintList": ["0123456789abcdef0123456789abcdef01234567"],
            },
            {"OpenIDConnectProviderArn": OIDC_ARN},
        )
        entry = IamCollector()._identity_providers(ctx, client)
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        saml = list(entry.data["saml"])
        oidc = list(entry.data["oidc"])
        assert saml[0]["Arn"] == SAML_ARN
        assert saml[0]["SAMLMetadataDocument"] == "<xml/>" * 200
        from .test_iam import thaw

        assert thaw(oidc[0]) == {
            "Arn": OIDC_ARN,
            "Url": "gitlab.example.com",
            "ClientIDList": ["app-1"],
            "ThumbprintList": ["0123456789abcdef0123456789abcdef01234567"],
        }

    def test_empty_lists_are_collected(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_saml_providers", {"SAMLProviderList": []}, {})
        stub.add_response("list_open_id_connect_providers", {"OpenIDConnectProviderList": []}, {})
        entry = IamCollector()._identity_providers(ctx, client)
        assert entry.status is CollectionStatus.collected
        assert list(entry.data["saml"]) == []
        assert list(entry.data["oidc"]) == []

    def test_get_detail_failure_fails_whole_key(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response("list_saml_providers", {"SAMLProviderList": [SAML_ROW]}, {})
        stub.add_client_error(
            "get_saml_provider",
            service_error_code="InternalFailure",
            service_message="boom",
            http_status_code=500,
        )
        entry = IamCollector()._identity_providers(ctx, client)
        assert entry.status is CollectionStatus.error
        assert entry.data is None  # partial provider data discarded
        assert entry.error_code == "InternalFailure"

    def test_access_denied(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_saml_providers",
            service_error_code="AccessDenied",
            service_message="no",
            http_status_code=403,
        )
        entry = IamCollector()._identity_providers(ctx, client)
        assert entry.status is CollectionStatus.access_denied


class TestAccessKeyLastUsed:
    def test_pagination_per_user_and_last_used(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_access_keys",
            {
                "AccessKeyMetadata": [
                    {
                        "UserName": "alice",
                        "AccessKeyId": "AKIAEXAMPLEKEY000001",
                        "Status": "Active",
                        "CreateDate": "2026-01-01T00:00:00+00:00",
                    }
                ],
                "IsTruncated": True,
                "Marker": "m1",
            },
            {"UserName": "alice"},
        )
        stub.add_response(
            "list_access_keys",
            {
                "AccessKeyMetadata": [
                    {
                        "UserName": "alice",
                        "AccessKeyId": "AKIAEXAMPLEKEY000002",
                        "Status": "Inactive",
                        "CreateDate": "2026-02-01T00:00:00+00:00",
                    }
                ],
                "IsTruncated": False,
            },
            {"UserName": "alice", "Marker": "m1"},
        )
        stub.add_response(
            "get_access_key_last_used",
            {
                "UserName": "alice",
                "AccessKeyLastUsed": {
                    "LastUsedDate": "2026-03-01T00:00:00+00:00",
                    "ServiceName": "s3",
                    "Region": "eu-west-1",
                },
            },
            {"AccessKeyId": "AKIAEXAMPLEKEY000001"},
        )
        stub.add_response(
            "get_access_key_last_used",
            {
                "UserName": "alice",
                # AWS returns string markers for never-used keys.
                "AccessKeyLastUsed": {"ServiceName": "null", "Region": "not_supported"},
            },
            {"AccessKeyId": "AKIAEXAMPLEKEY000002"},
        )
        entry = IamCollector()._access_key_last_used(ctx, client, auth_with_users("alice"))
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        rows = [dict(r) for r in entry.data]
        assert len(rows) == 2
        first = {k: v for k, v in rows[0].items()}
        assert first["UserName"] == "alice"
        assert first["AccessKeyId"] == "AKIAEXAMPLEKEY000001"
        assert first["Status"] == "Active"
        assert first["LastUsedDate"] == "2026-03-01T00:00:00+00:00"
        assert first["ServiceName"] == "s3"
        assert first["Region"] == "eu-west-1"
        # Never-used key: no LastUsedDate; AWS sends string markers.
        assert rows[1]["LastUsedDate"] is None
        assert rows[1]["ServiceName"] == "null"
        assert rows[1]["Region"] == "not_supported"

    def test_no_users_is_empty_collected(self, session, ctx):
        client, _ = stubbed_client(session, "iam")
        entry = IamCollector()._access_key_last_used(ctx, client, auth_with_users())
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == []

    def test_dependency_not_collected(self, session, ctx):
        client, _ = stubbed_client(session, "iam")
        entry = IamCollector()._access_key_last_used(ctx, client, AUTH_DENIED)
        assert entry.status is CollectionStatus.error
        assert entry.error_code == "DependencyNotCollected"
        assert entry.data is None

    def test_sub_call_failure_yields_no_partial_rows(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_access_keys",
            {
                "AccessKeyMetadata": [
                    {
                        "UserName": "alice",
                        "AccessKeyId": "AKIAEXAMPLEKEY000001",
                        "Status": "Active",
                        "CreateDate": "2026-01-01T00:00:00+00:00",
                    }
                ],
                "IsTruncated": False,
            },
            {"UserName": "alice"},
        )
        stub.add_client_error(
            "get_access_key_last_used",
            service_error_code="InternalFailure",
            service_message="boom",
            http_status_code=500,
        )
        entry = IamCollector()._access_key_last_used(ctx, client, auth_with_users("alice"))
        assert entry.status is CollectionStatus.error
        assert entry.data is None
        assert entry.error_code == "InternalFailure"


class TestMfaDevices:
    def test_virtual_and_per_user_devices(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_virtual_mfa_devices",
            {
                "VirtualMFADevices": [{"SerialNumber": "arn:aws:iam::mfa/alice"}],
                "IsTruncated": False,
            },
            {"AssignmentStatus": "Any"},
        )
        stub.add_response(
            "list_mfa_devices",
            {
                "MFADevices": [
                    {
                        "SerialNumber": "arn:aws:iam::mfa/alice",
                        "UserName": "alice",
                        "EnableDate": "2026-01-01T00:00:00+00:00",
                    }
                ],
                "IsTruncated": False,
            },
            {"UserName": "alice"},
        )
        entry = IamCollector()._mfa_devices(ctx, client, auth_with_users("alice"))
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert len(list(entry.data["virtual"])) == 1
        by_user = entry.data["by_user"]
        assert list(by_user["alice"])[0]["SerialNumber"] == "arn:aws:iam::mfa/alice"

    def test_virtual_device_evidence_keeps_only_reduced_fields(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_virtual_mfa_devices",
            {
                "VirtualMFADevices": [
                    {
                        "SerialNumber": "arn:aws:iam::123456789012:mfa/alice",
                        "Base32StringSeed": b"synthetic-seed-marker",
                        "QRCodePNG": b"synthetic-qr-marker",
                        "EnableDate": "2026-01-01T00:00:00+00:00",
                        "User": {
                            "Path": "/",
                            "UserName": "alice",
                            "UserId": "AIDAEXAMPLEALICE",
                            "Arn": "arn:aws:iam::123456789012:user/alice",
                            "CreateDate": "2025-12-01T00:00:00+00:00",
                        },
                        "Tags": [{"Key": "owner", "Value": "synthetic-tag-marker"}],
                    }
                ],
                "IsTruncated": False,
            },
            {"AssignmentStatus": "Any"},
        )
        stub.add_response(
            "list_mfa_devices",
            {"MFADevices": [], "IsTruncated": False},
            {"UserName": "alice"},
        )
        entry = IamCollector()._mfa_devices(ctx, client, auth_with_users("alice"))
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        assert list(entry.data["virtual"]) == [
            {
                "SerialNumber": "arn:aws:iam::123456789012:mfa/alice",
                "EnableDate": "2026-01-01T00:00:00+00:00",
                "User": {
                    "UserName": "alice",
                    "UserId": "AIDAEXAMPLEALICE",
                    "Arn": "arn:aws:iam::123456789012:user/alice",
                },
            }
        ]
        evidence = repr(entry.data)
        for marker in ("synthetic-seed-marker", "synthetic-qr-marker", "synthetic-tag-marker"):
            assert marker not in evidence

    def test_dependency_not_collected(self, session, ctx):
        client, _ = stubbed_client(session, "iam")
        entry = IamCollector()._mfa_devices(ctx, client, AUTH_DENIED)
        assert entry.error_code == "DependencyNotCollected"

    def test_per_user_failure_fails_whole_key(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_virtual_mfa_devices",
            {"VirtualMFADevices": [], "IsTruncated": False},
            {"AssignmentStatus": "Any"},
        )
        stub.add_client_error(
            "list_mfa_devices",
            service_error_code="AccessDenied",
            service_message="no",
            http_status_code=403,
        )
        entry = IamCollector()._mfa_devices(ctx, client, auth_with_users("alice", "bob"))
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None


class TestRoles:
    def test_pagination_across_pages_and_normalization(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_roles",
            {
                "Roles": [
                    {
                        "Path": "/",
                        "RoleName": "admin-role",
                        "RoleId": "AROAROLEEXAMPLEID0000001",
                        "Arn": f"arn:aws:iam::{ACCOUNT}:role/admin-role",
                        "CreateDate": "2026-01-01T00:00:00+00:00",
                        "MaxSessionDuration": 7200,
                    }
                ],
                "IsTruncated": True,
                "Marker": "m1",
            },
            {},
        )
        stub.add_response(
            "list_roles",
            {
                "Roles": [
                    {
                        "Path": "/aws-service-role/",
                        "RoleName": "AWSServiceRoleForX",
                        "RoleId": "AROAROLEEXAMPLEID0000002",
                        "Arn": f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/x",
                        "CreateDate": "2026-01-02T00:00:00+00:00",
                        "MaxSessionDuration": 3600,
                    }
                ],
                "IsTruncated": False,
            },
            {"Marker": "m1"},
        )
        entry = IamCollector()._roles(ctx, client)
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        rows = [dict(r) for r in entry.data]
        assert [r["RoleName"] for r in rows] == ["admin-role", "AWSServiceRoleForX"]
        assert rows[0]["MaxSessionDuration"] == 7200
        assert rows[0]["Path"] == "/"
        # Fields outside the normalization contract are dropped.
        assert "RoleId" not in rows[0]

    def test_missing_max_session_duration_kept_as_none(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_response(
            "list_roles",
            {
                "Roles": [
                    {
                        "Path": "/",
                        "RoleName": "r",
                        "RoleId": "AROAROLEEXAMPLEID0000001",
                        "Arn": f"arn:aws:iam::{ACCOUNT}:role/r",
                        "CreateDate": "2026-01-01T00:00:00+00:00",
                    }
                ],
                "IsTruncated": False,
            },
            {},
        )
        entry = IamCollector()._roles(ctx, client)
        assert dict(list(entry.data)[0])["MaxSessionDuration"] is None

    def test_access_denied(self, session, ctx):
        client, stub = stubbed_client(session, "iam")
        stub.add_client_error(
            "list_roles",
            service_error_code="AccessDenied",
            service_message="denied",
            http_status_code=403,
        )
        entry = IamCollector()._roles(ctx, client)
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None
