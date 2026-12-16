"""Closed raw-archive projections for IAM reads.

Each projection keeps only the members that the IAM evidence in ``collect/aws/iam.py`` is built
from, and no pagination tokens. Credential report content, virtual MFA seeds and QR codes, SAML
metadata documents, SAML private key identifiers and all tags are never archived. Policy documents
are kept only where the evidence keeps them: account authorization details and managed policy
versions. Errors keep only the classified error code.
"""

from collections.abc import Callable, Mapping
from typing import Any

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.network_path_archive import MalformedNetworkListing

COLLECTOR = "iam"
SERVICE = "iam"
AUTHORIZATION_LISTS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")
CREDENTIAL_REPORT_FIELDS = ("GeneratedTime", "ReportFormat")
ROLE_FIELDS = ("Arn", "RoleName", "Path", "CreateDate", "MaxSessionDuration")
ACCESS_KEY_FIELDS = ("UserName", "AccessKeyId", "Status", "CreateDate")
LAST_USED_FIELDS = ("LastUsedDate", "ServiceName", "Region")
MFA_FIELDS = ("UserName", "SerialNumber", "EnableDate")
VIRTUAL_MFA_FIELDS = ("User", "SerialNumber", "EnableDate")
SAML_FIELDS = ("CreateDate", "ValidUntil", "AssertionEncryptionMode")
OIDC_FIELDS = ("CreateDate",)
OPERATIONS = frozenset(
    (SERVICE, operation)
    for operation in (
        "GetAccessKeyLastUsed",
        "GetAccountAuthorizationDetails",
        "GetCredentialReport",
        "GetOpenIDConnectProvider",
        "GetPolicy",
        "GetPolicyVersion",
        "GetSAMLProvider",
        "ListAccessKeys",
        "ListMFADevices",
        "ListRoles",
        "ListVirtualMFADevices",
    )
)


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise MalformedNetworkListing
    return value


def _rows(response: Any, member: str) -> list[Mapping[str, Any]]:
    rows = _mapping(response).get(member) or []
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        raise MalformedNetworkListing
    return rows


def _closed(row: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {field: row[field] for field in fields if row.get(field) is not None}


def _identifiers(params: Any, *names: str) -> dict[str, str]:
    source = params if isinstance(params, Mapping) else {}
    return {name: source[name] for name in names if isinstance(source.get(name), str)}


def _authorization_details(params: Any, response: Any) -> tuple[dict, dict]:
    _mapping(response)
    kept = {name: [dict(row) for row in _rows(response, name)] for name in AUTHORIZATION_LISTS}
    return {}, kept


def _credential_report(params: Any, response: Any) -> tuple[dict, dict]:
    return {}, _closed(_mapping(response), CREDENTIAL_REPORT_FIELDS)


def _policy(params: Any, response: Any) -> tuple[dict, dict]:
    policy = _mapping(_mapping(response).get("Policy"))
    return _identifiers(params, "PolicyArn"), {"Policy": _closed(policy, ("DefaultVersionId",))}


def _policy_version(params: Any, response: Any) -> tuple[dict, dict]:
    version = _mapping(_mapping(response).get("PolicyVersion"))
    kept = {"PolicyVersion": _closed(version, ("Document",))}
    return _identifiers(params, "PolicyArn", "VersionId"), kept


def _saml_provider(params: Any, response: Any) -> tuple[dict, dict]:
    return _identifiers(params, "SAMLProviderArn"), _closed(_mapping(response), SAML_FIELDS)


def _oidc_provider(params: Any, response: Any) -> tuple[dict, dict]:
    provider = _mapping(response)
    return _identifiers(params, "OpenIDConnectProviderArn"), _closed(provider, OIDC_FIELDS)


def _roles(params: Any, response: Any) -> tuple[dict, dict]:
    kept = [_closed(row, ROLE_FIELDS) for row in _rows(response, "Roles")]
    return {}, {"Roles": kept}


def _access_keys(params: Any, response: Any) -> tuple[dict, dict]:
    kept = [_closed(row, ACCESS_KEY_FIELDS) for row in _rows(response, "AccessKeyMetadata")]
    return _identifiers(params, "UserName"), {"AccessKeyMetadata": kept}


def _access_key_last_used(params: Any, response: Any) -> tuple[dict, dict]:
    last_used = _mapping(_mapping(response).get("AccessKeyLastUsed"))
    kept = {"AccessKeyLastUsed": _closed(last_used, LAST_USED_FIELDS)}
    return _identifiers(params, "AccessKeyId"), kept


def _mfa_devices(params: Any, response: Any) -> tuple[dict, dict]:
    kept = [_closed(row, MFA_FIELDS) for row in _rows(response, "MFADevices")]
    return _identifiers(params, "UserName"), {"MFADevices": kept}


def _virtual_mfa_devices(params: Any, response: Any) -> tuple[dict, dict]:
    kept = [_closed(row, VIRTUAL_MFA_FIELDS) for row in _rows(response, "VirtualMFADevices")]
    return {}, {"VirtualMFADevices": kept}


_PROJECTIONS: dict[str, Callable[[Any, Any], tuple[dict, dict]]] = {
    "GetAccountAuthorizationDetails": _authorization_details,
    "GetCredentialReport": _credential_report,
    "GetPolicy": _policy,
    "GetPolicyVersion": _policy_version,
    "GetSAMLProvider": _saml_provider,
    "GetOpenIDConnectProvider": _oidc_provider,
    "ListRoles": _roles,
    "ListAccessKeys": _access_keys,
    "GetAccessKeyLastUsed": _access_key_last_used,
    "ListMFADevices": _mfa_devices,
    "ListVirtualMFADevices": _virtual_mfa_devices,
}


def project_archive(operation, *, params, response, error, http_status):
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    try:
        kept_params, kept = _PROJECTIONS[operation](params, response)
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    return kept_params, kept, None, "success"
