"""Global IAM collector (F2-IAM-C1).

Produces the global IAM evidence keys: ``iam/authorization_details``,
``iam/credential_report``, ``iam/password_policy``, ``iam/account_summary``,
``iam/organizations_features``, ``iam/managed_policy_documents``,
``iam/identity_providers``, ``iam/access_key_last_used``, ``iam/mfa_devices`` and
``iam/roles``. ``iam/mfa_devices`` is ``{"virtual": [...], "by_user": {...}}``; each
virtual device keeps only ``SerialNumber``, ``EnableDate`` and ``User`` (reduced to
``UserName``, ``UserId`` and ``Arn``). The virtual MFA seed, the QR code and the tags
are never stored.

All calls are global (region ``"global"``) and errors follow the framework rules: never
partial data, never silent ``[]`` for failures.

Key decisions taken from the botocore model
(``.venv/lib/python3.13/site-packages/botocore/data/iam/2010-05-08/``):

- ``GetAccountAuthorizationDetails`` is called with an explicit
  ``Filter=["User","Role","Group","LocalManagedPolicy"]``. The operation
  documentation says it "retrieves information about all IAM users, groups,
  roles, and policies", the request ``entityListType`` enum includes
  ``AWSManagedPolicy``, and the paginator merges exactly the four result keys
  ``UserDetailList``/``GroupDetailList``/``RoleDetailList``/``Policies``
  (paginators-1.json). With no filter the whole AWS-managed policy catalog
  would be paginated back, so we filter and fetch only the AWS-managed
  documents that are actually ATTACHED (key ``iam/managed_policy_documents``).
- Policy documents returned by the IAM API are URL-encoded per the operation
  documentation; they are decoded to JSON objects before being stored as
  evidence. A decode failure makes the WHOLE entry an error (no partial data).
- The credential report follows the documented Generate->poll State->Get flow
  with an injectable ``sleep`` and bounded attempts; ``ReportInProgress`` /
  ``ReportNotPresent`` / ``ReportExpired`` codes drive the state machine, and
  ``Content`` (bytes) is parsed as CSV keeping AWS string values.
- ``GetAccountPasswordPolicy`` returning ``NoSuchEntity`` is a REAL state
  (no policy configured), stored as ``collected`` with
  ``{"configured": false}`` so the evidence preserves that state.
"""

import csv
import io
import json
import time
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from botocore.exceptions import ClientError

from drystone.collect.base import (
    GLOBAL_REGION,
    CollectionContext,
    Collector,
    _build_entry,
    _failure_entry,
    collect_call,
    collect_paginated,
    collect_paginated_multi,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry

#: Entity types requested from GetAccountAuthorizationDetails. AWS-managed
#: policies are fetched per attached ARN in iam/managed_policy_documents
#: instead of pulling the whole catalog (see module docstring).
GAAD_FILTER = ["User", "Role", "Group", "LocalManagedPolicy"]

#: Response list keys of GAAD (matches the botocore paginator result_key).
GAAD_RESULT_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")

_KEY_AUTHORIZATION_DETAILS = "iam/authorization_details"
_KEY_CREDENTIAL_REPORT = "iam/credential_report"
_KEY_PASSWORD_POLICY = "iam/password_policy"
_KEY_ACCOUNT_SUMMARY = "iam/account_summary"
_KEY_ORGANIZATIONS_FEATURES = "iam/organizations_features"
_KEY_MANAGED_POLICY_DOCUMENTS = "iam/managed_policy_documents"
_KEY_IDENTITY_PROVIDERS = "iam/identity_providers"
_KEY_ACCESS_KEY_LAST_USED = "iam/access_key_last_used"
_KEY_MFA_DEVICES = "iam/mfa_devices"
_KEY_ROLES = "iam/roles"

#: Keys under which IAM returns URL-encoded policy documents.
_ENCODED_DOCUMENT_KEYS = ("PolicyDocument", "AssumeRolePolicyDocument", "Document")

#: Prefix marking an AWS-managed policy ARN (partition-agnostic).
_AWS_MANAGED_MARKER = ":iam::aws:policy/"


class PolicyDocumentDecodeError(ValueError):
    """A URL-encoded IAM policy document could not be decoded to JSON."""


class CredentialReportTimeout(RuntimeError):
    """The credential report did not reach COMPLETE within the attempt bound."""


def decode_policy_document(raw: Any, *, path: str = "") -> dict[str, Any]:
    """Return an IAM policy document as a plain JSON object.

    Parse plain JSON first (as Organizations SCP content is plain JSON), then
    try URL decoding for encoded IAM documents. Other IAM calls such as
    GetPolicyVersion already return a parsed dict from the SDK (pass it
    through). Anything else is a decode failure.
    """
    if isinstance(raw, Mapping):
        return dict(raw)
    if not isinstance(raw, str):
        raise PolicyDocumentDecodeError(
            f"policy document at {path!r} has unexpected type {type(raw).__name__}"
        )
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        try:
            # IAM returns URL-encoded documents; Organizations SCP Content is
            # plain JSON and may contain literal percent escapes in strings.
            document = json.loads(urllib.parse.unquote(raw))
        except (TypeError, json.JSONDecodeError) as exc:
            raise PolicyDocumentDecodeError(
                f"cannot decode policy document at {path!r}: {exc}"
            ) from exc
    if not isinstance(document, dict):
        raise PolicyDocumentDecodeError(
            f"policy document at {path!r} decoded to {type(document).__name__}, expected object"
        )
    return document


def _decode_documents(value: Any, path: str = "$") -> Any:
    """Recursively decode every URL-encoded policy document found in ``value``."""
    if isinstance(value, dict):
        decoded: dict[str, Any] = {}
        for name, item in value.items():
            child = f"{path}.{name}"
            if name in _ENCODED_DOCUMENT_KEYS and isinstance(item, str):
                decoded[name] = decode_policy_document(item, path=child)
            else:
                decoded[name] = _decode_documents(item, child)
        return decoded
    if isinstance(value, list):
        return [_decode_documents(item, f"{path}[{index}]") for index, item in enumerate(value)]
    return value


def _parse_credential_report_csv(content: Any) -> list[dict[str, str]]:
    """Decode report ``Content`` (bytes or str, UTF-8) into a list of row dicts."""
    if isinstance(content, (bytes, bytearray)):
        text = content.decode("utf-8")
    elif isinstance(content, str):
        text = content
    else:
        raise PolicyDocumentDecodeError(
            f"credential report content has unexpected type {type(content).__name__}"
        )
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "user" not in reader.fieldnames:
        raise ValueError("credential report CSV is missing the expected 'user' header")
    return list(reader)


def _error_code_of(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", ""))
    return type(exc).__name__


def _aws_managed_arns(auth_data: Mapping[str, Any]) -> list[str]:
    """ARNs of AWS-managed policies ATTACHED to any user/group/role."""
    arns: set[str] = set()
    for section in ("UserDetailList", "GroupDetailList", "RoleDetailList"):
        for entity in auth_data.get(section) or []:
            if not isinstance(entity, Mapping):
                continue
            for policy in entity.get("AttachedManagedPolicies") or []:
                if isinstance(policy, Mapping):
                    arn = str(policy.get("PolicyArn") or "")
                    if _AWS_MANAGED_MARKER in arn:
                        arns.add(arn)
    return sorted(arns)


def _user_names(auth_data: Mapping[str, Any]) -> list[str]:
    """User names from a (frozen) authorization_details payload."""
    names = []
    for user in auth_data.get("UserDetailList") or []:
        if isinstance(user, Mapping):
            name = user.get("UserName")
            if isinstance(name, str) and name:
                names.append(name)
    return names


#: Fields kept from each virtual MFA device. Base32StringSeed and QRCodePNG are
#: secrets and Tags may carry client data, so none of the three is ever stored.
_VIRTUAL_DEVICE_FIELDS = ("SerialNumber", "EnableDate")

#: Fields kept from the ``User`` (assignee) of a virtual MFA device.
_VIRTUAL_USER_FIELDS = ("UserName", "UserId", "Arn")


def _virtual_device_evidence(device: Any) -> dict[str, Any] | None:
    """Reduce one ListVirtualMFADevices entry to the evidence shape.

    A present ``User`` key is always kept, reduced or as ``None`` when malformed, so the
    facts still see an assignment and flag it. A non-object entry becomes ``None`` for the
    same reason.
    """
    if not isinstance(device, Mapping):
        return None
    reduced: dict[str, Any] = {
        field: device[field] for field in _VIRTUAL_DEVICE_FIELDS if device.get(field) is not None
    }
    if "User" in device:
        user = device["User"]
        reduced["User"] = (
            {field: user[field] for field in _VIRTUAL_USER_FIELDS if user.get(field) is not None}
            if isinstance(user, Mapping)
            else None
        )
    return reduced


def _dependency_error(
    ctx: CollectionContext,
    *,
    key: str,
    api_calls: tuple[str, ...],
    dependency: EvidenceEntry,
) -> EvidenceEntry | None:
    """Error entry when a derived key cannot be computed because its dependency failed."""
    if dependency.status is CollectionStatus.collected:
        return None
    return _build_entry(
        ctx,
        key=key,
        region=GLOBAL_REGION,
        status=CollectionStatus.error,
        data=None,
        api_calls=api_calls,
        code="DependencyNotCollected",
        message=(
            f"{key!r} depends on {_KEY_AUTHORIZATION_DETAILS!r} which was not collected "
            f"(status {dependency.status.value})"
        ),
    )


class IamCollector(Collector):
    """Collect every global IAM evidence key listed in the module docstring."""

    service = "iam"
    scope = "global"
    produces = {
        _KEY_AUTHORIZATION_DETAILS: ("iam:GetAccountAuthorizationDetails",),
        _KEY_CREDENTIAL_REPORT: (
            "iam:GenerateCredentialReport",
            "iam:GetCredentialReport",
        ),
        _KEY_PASSWORD_POLICY: ("iam:GetAccountPasswordPolicy",),
        _KEY_ACCOUNT_SUMMARY: ("iam:GetAccountSummary",),
        _KEY_ORGANIZATIONS_FEATURES: ("iam:ListOrganizationsFeatures",),
        _KEY_MANAGED_POLICY_DOCUMENTS: (
            "iam:GetAccountAuthorizationDetails",
            "iam:GetPolicy",
            "iam:GetPolicyVersion",
        ),
        _KEY_IDENTITY_PROVIDERS: (
            "iam:ListSAMLProviders",
            "iam:GetSAMLProvider",
            "iam:ListOpenIDConnectProviders",
            "iam:GetOpenIDConnectProvider",
        ),
        _KEY_ACCESS_KEY_LAST_USED: (
            "iam:GetAccountAuthorizationDetails",
            "iam:ListAccessKeys",
            "iam:GetAccessKeyLastUsed",
        ),
        _KEY_MFA_DEVICES: (
            "iam:GetAccountAuthorizationDetails",
            "iam:ListVirtualMFADevices",
            "iam:ListMFADevices",
        ),
        # GAAD RoleDetail has no MaxSessionDuration (verified in the botocore iam
        # model); ListRoles is the only source for it.
        _KEY_ROLES: ("iam:ListRoles",),
    }

    def __init__(
        self,
        *,
        sleep: Callable[[float], None] = time.sleep,
        max_report_attempts: int = 10,
        report_interval_seconds: float = 2.0,
    ) -> None:
        self.sleep = sleep
        self.max_report_attempts = max_report_attempts
        self.report_interval_seconds = report_interval_seconds

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        client = ctx.client("iam", GLOBAL_REGION)
        authorization = self._authorization_details(ctx, client)
        yield authorization
        yield self._credential_report(ctx, client)
        yield self._password_policy(ctx, client)
        yield self._account_summary(ctx, client)
        yield self._organizations_features(ctx, client)
        yield self._managed_policy_documents(ctx, client, authorization)
        yield self._identity_providers(ctx, client)
        yield self._access_key_last_used(ctx, client, authorization)
        yield self._mfa_devices(ctx, client, authorization)
        yield self._roles(ctx, client)

    # -- iam/authorization_details -------------------------------------------

    def _authorization_details(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        return collect_paginated_multi(
            ctx,
            key=_KEY_AUTHORIZATION_DETAILS,
            region=GLOBAL_REGION,
            client=client,
            operation="get_account_authorization_details",
            result_keys=GAAD_RESULT_KEYS,
            api_calls=self.produces[_KEY_AUTHORIZATION_DETAILS],
            transform=_decode_documents,
            Filter=GAAD_FILTER,
        )

    # -- iam/credential_report --------------------------------------------------

    def _credential_report(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        api_calls = self.produces[_KEY_CREDENTIAL_REPORT]
        try:
            content = self._poll_credential_report(client)
            rows = _parse_credential_report_csv(content)
        except CredentialReportTimeout as exc:
            return _build_entry(
                ctx,
                key=_KEY_CREDENTIAL_REPORT,
                region=GLOBAL_REGION,
                status=CollectionStatus.error,
                data=None,
                api_calls=api_calls,
                code="CredentialReportTimeout",
                message=str(exc),
            )
        except Exception as exc:  # noqa: BLE001 - classified, never swallowed
            return _failure_entry(
                ctx,
                key=_KEY_CREDENTIAL_REPORT,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_CREDENTIAL_REPORT,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data=rows,
            api_calls=api_calls,
        )

    def _poll_credential_report(self, client: Any) -> Any:
        """Generate -> poll State -> Get, bounded by ``max_report_attempts``.

        Returns the raw ``Content`` of GetCredentialReport. Handles the
        documented ReportInProgress / ReportNotPresent / ReportExpired codes.
        """
        state: str | None = None
        for _attempt in range(self.max_report_attempts):
            if state != "COMPLETE":
                try:
                    state = str(client.generate_credential_report()["State"])
                except ClientError as exc:
                    code = _error_code_of(exc)
                    if code == "ReportInProgress":
                        state = "INPROGRESS"
                    else:
                        raise
                if state != "COMPLETE":
                    self.sleep(self.report_interval_seconds)
                    continue
            try:
                return client.get_credential_report()["Content"]
            except ClientError as exc:
                code = _error_code_of(exc)
                if code == "ReportInProgress":
                    state = "INPROGRESS"
                elif code in ("ReportNotPresent", "ReportExpired"):
                    state = None  # regenerate on the next attempt
                else:
                    raise
                self.sleep(self.report_interval_seconds)
        raise CredentialReportTimeout(
            f"credential report not COMPLETE after {self.max_report_attempts} attempts"
        )

    # -- iam/password_policy ----------------------------------------------------

    def _password_policy(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        api_calls = self.produces[_KEY_PASSWORD_POLICY]
        try:
            response = client.get_account_password_policy()
            policy = response["PasswordPolicy"]
        except Exception as exc:  # noqa: BLE001 - classified, never swallowed
            if isinstance(exc, ClientError) and _error_code_of(exc) == "NoSuchEntity":
                # Real state: no password policy configured (IAM defaults apply).
                return _build_entry(
                    ctx,
                    key=_KEY_PASSWORD_POLICY,
                    region=GLOBAL_REGION,
                    status=CollectionStatus.collected,
                    data={"configured": False},
                    api_calls=api_calls,
                )
            return _failure_entry(
                ctx,
                key=_KEY_PASSWORD_POLICY,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_PASSWORD_POLICY,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data={"configured": True, "policy": policy},
            api_calls=api_calls,
        )

    # -- iam/account_summary ------------------------------------------------------

    def _account_summary(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        return collect_call(
            ctx,
            key=_KEY_ACCOUNT_SUMMARY,
            region=GLOBAL_REGION,
            client=client,
            operation="get_account_summary",
            result_key="SummaryMap",
            api_calls=self.produces[_KEY_ACCOUNT_SUMMARY],
        )

    # -- iam/organizations_features -------------------------------------------

    def _organizations_features(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        # Optional evidence: member accounts typically get AccessDenied, which
        # is recorded as its classified status in the evidence entry.
        # When IAM trusted access is disabled for the organization, the API
        # returns ServiceAccessNotEnabledException: the call succeeded in
        # proving this capability is not enabled, so classify it as service_disabled.
        entry = collect_call(
            ctx,
            key=_KEY_ORGANIZATIONS_FEATURES,
            region=GLOBAL_REGION,
            client=client,
            operation="list_organizations_features",
            result_key="EnabledFeatures",
            api_calls=self.produces[_KEY_ORGANIZATIONS_FEATURES],
            service_disabled=("ServiceAccessNotEnabledException",),
        )
        if entry.error_code == "OrganizationNotFoundException":
            return _build_entry(
                ctx,
                key=_KEY_ORGANIZATIONS_FEATURES,
                region=GLOBAL_REGION,
                status=CollectionStatus.collected,
                data={"organization_id": None, "enabled_features": []},
                api_calls=self.produces[_KEY_ORGANIZATIONS_FEATURES],
            )
        return entry

    # -- iam/roles ------------------------------------------------------------

    def _roles(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        """Fully paginated ListRoles normalized to the fields in the evidence."""
        entry = collect_paginated(
            ctx,
            key=_KEY_ROLES,
            region=GLOBAL_REGION,
            client=client,
            operation="list_roles",
            result_key="Roles",
            api_calls=self.produces[_KEY_ROLES],
        )
        if entry.status is not CollectionStatus.collected:
            return entry
        normalized = [
            {
                "RoleName": role.get("RoleName"),
                "Arn": role.get("Arn"),
                "Path": role.get("Path"),
                "MaxSessionDuration": role.get("MaxSessionDuration"),
                "CreateDate": role.get("CreateDate"),
            }
            for role in entry.data
        ]
        return _build_entry(
            ctx,
            key=_KEY_ROLES,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data=normalized,
            api_calls=self.produces[_KEY_ROLES],
        )

    # -- iam/identity_providers -------------------------------------------------

    def _identity_providers(self, ctx: CollectionContext, client: Any) -> EvidenceEntry:
        api_calls = self.produces[_KEY_IDENTITY_PROVIDERS]
        try:
            saml = []
            for provider in client.list_saml_providers().get("SAMLProviderList") or []:
                arn = str(provider["Arn"])
                detail = client.get_saml_provider(SAMLProviderArn=arn)
                entry = dict(provider)
                entry["SAMLMetadataDocument"] = detail.get("SAMLMetadataDocument")
                entry["SAMLProviderUUID"] = detail.get("SAMLProviderUUID")
                saml.append(entry)
            oidc = []
            for provider in (
                client.list_open_id_connect_providers().get("OpenIDConnectProviderList") or []
            ):
                arn = str(provider["Arn"])
                detail = client.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
                oidc.append(
                    {
                        "Arn": arn,
                        "Url": detail.get("Url"),
                        "ClientIDList": list(detail.get("ClientIDList") or []),
                        "ThumbprintList": list(detail.get("ThumbprintList") or []),
                    }
                )
        except Exception as exc:  # noqa: BLE001 - any sub-call failure fails the key
            return _failure_entry(
                ctx,
                key=_KEY_IDENTITY_PROVIDERS,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_IDENTITY_PROVIDERS,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data={"saml": saml, "oidc": oidc},
            api_calls=api_calls,
        )

    # -- iam/access_key_last_used ----------------------------------------------

    def _access_key_last_used(
        self, ctx: CollectionContext, client: Any, authorization: EvidenceEntry
    ) -> EvidenceEntry:
        api_calls = self.produces[_KEY_ACCESS_KEY_LAST_USED]
        dependency = _dependency_error(
            ctx, key=_KEY_ACCESS_KEY_LAST_USED, api_calls=api_calls, dependency=authorization
        )
        if dependency is not None:
            return dependency
        rows: list[dict[str, Any]] = []
        try:
            for user in _user_names(authorization.data):
                keys: list[Any] = []
                paginator = client.get_paginator("list_access_keys")
                for page in paginator.paginate(UserName=user):
                    keys.extend(page.get("AccessKeyMetadata") or [])
                for key in keys:
                    access_key_id = str(key["AccessKeyId"])
                    last_used = client.get_access_key_last_used(AccessKeyId=access_key_id)[
                        "AccessKeyLastUsed"
                    ]
                    rows.append(
                        {
                            "UserName": user,
                            "AccessKeyId": access_key_id,
                            "Status": key.get("Status"),
                            "CreateDate": key.get("CreateDate"),
                            "LastUsedDate": last_used.get("LastUsedDate"),
                            "ServiceName": last_used.get("ServiceName"),
                            "Region": last_used.get("Region"),
                        }
                    )
        except Exception as exc:  # noqa: BLE001 - never partial, whole key classified
            return _failure_entry(
                ctx,
                key=_KEY_ACCESS_KEY_LAST_USED,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_ACCESS_KEY_LAST_USED,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data=rows,
            api_calls=api_calls,
        )

    # -- iam/mfa_devices ----------------------------------------------------------

    def _mfa_devices(
        self, ctx: CollectionContext, client: Any, authorization: EvidenceEntry
    ) -> EvidenceEntry:
        api_calls = self.produces[_KEY_MFA_DEVICES]
        dependency = _dependency_error(
            ctx, key=_KEY_MFA_DEVICES, api_calls=api_calls, dependency=authorization
        )
        if dependency is not None:
            return dependency
        try:
            virtual: list[Any] = []
            vpaginator = client.get_paginator("list_virtual_mfa_devices")
            for page in vpaginator.paginate(AssignmentStatus="Any"):
                virtual.extend(
                    _virtual_device_evidence(device)
                    for device in page.get("VirtualMFADevices") or []
                )
            by_user: dict[str, list[Any]] = {}
            for user in _user_names(authorization.data):
                devices: list[Any] = []
                mpaginator = client.get_paginator("list_mfa_devices")
                for page in mpaginator.paginate(UserName=user):
                    devices.extend(page.get("MFADevices") or [])
                by_user[user] = devices
        except Exception as exc:  # noqa: BLE001 - never partial, whole key classified
            return _failure_entry(
                ctx,
                key=_KEY_MFA_DEVICES,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_MFA_DEVICES,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data={"virtual": virtual, "by_user": by_user},
            api_calls=api_calls,
        )

    # -- iam/managed_policy_documents ---------------------------------------------

    def _managed_policy_documents(
        self, ctx: CollectionContext, client: Any, authorization: EvidenceEntry
    ) -> EvidenceEntry:
        api_calls = self.produces[_KEY_MANAGED_POLICY_DOCUMENTS]
        dependency = _dependency_error(
            ctx,
            key=_KEY_MANAGED_POLICY_DOCUMENTS,
            api_calls=api_calls,
            dependency=authorization,
        )
        if dependency is not None:
            return dependency
        arns = _aws_managed_arns(authorization.data)
        try:
            documents: list[dict[str, Any]] = []
            for arn in arns:
                policy = client.get_policy(PolicyArn=arn)["Policy"]
                version_id = str(policy["DefaultVersionId"])
                version = client.get_policy_version(PolicyArn=arn, VersionId=version_id)
                documents.append(
                    {
                        "Arn": arn,
                        "DefaultVersionId": version_id,
                        "Document": decode_policy_document(
                            version["PolicyVersion"]["Document"], path=arn
                        ),
                    }
                )
        except Exception as exc:  # noqa: BLE001 - any per-policy failure fails the key
            return _failure_entry(
                ctx,
                key=_KEY_MANAGED_POLICY_DOCUMENTS,
                region=GLOBAL_REGION,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_MANAGED_POLICY_DOCUMENTS,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data=documents,
            api_calls=api_calls,
        )
