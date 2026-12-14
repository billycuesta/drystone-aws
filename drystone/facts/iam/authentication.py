"""Describe authentication observations from a saved full snapshot, not effective access."""

import re
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.iam_credentials import (
    ROOT_USER,
    credential_report_rows,
    report_bool,
    unusable_credential_entries,
)
from drystone.facts.iam.iam_entities import entity_list, iter_entities
from drystone.facts.iam.policy_documents import AWS_MANAGED_MARKER

FACT = "drystone.facts.iam.authentication:authentication"
_PROVIDERS = "iam/identity_providers"
_INSTANCES = "sso/instances"
_ORG = "organizations/organization"
_REPORT = "iam/credential_report"
_DEVICES = "iam/mfa_devices"
_AUTH = "iam/authorization_details"
_MANAGED = "iam/managed_policy_documents"
_SEQUENCE = (list, tuple)
_MFA_KEY = "aws:multifactorauthpresent"


def _field(row: Any, key: str) -> Any:
    return row.get(key) if isinstance(row, Mapping) else None


def _arn_list(rows: Any, field: str, pattern: str) -> tuple[list[str] | None, bool]:
    if not isinstance(rows, _SEQUENCE):
        return None, False
    arns = set()
    for row in rows:
        arn = _field(row, field)
        if isinstance(arn, str) and re.fullmatch(pattern, arn):
            arns.add(arn)
    return sorted(arns), len(arns) == len(rows)


def _federation(data: Any, gaps: list[str]) -> dict:
    federation = {}
    for protocol in ("saml", "oidc"):
        providers, complete = _arn_list(
            _field(data, protocol), "Arn", rf"arn:[^:]+:iam::\d{{12}}:{protocol}-provider/\S+"
        )
        if data is not None and not complete:
            gaps.append(f"Malformed {protocol.upper()} provider listing or provider ARN.")
        status = "configured" if providers else "not_configured" if complete else "unavailable"
        federation[protocol] = {
            "status": status,
            "providers": providers if complete or providers else None,
        }
    return federation


def _account_scope(data: Any, account_id: str | None, gaps: list[str]) -> str:
    org = _field(data, "organization_id")
    management = _field(data, "management_account_id")
    if isinstance(data, Mapping) and {"organization_id", "management_account_id"} <= data.keys():
        if org is None and management is None:
            return "standalone"
        if (
            isinstance(org, str)
            and org
            and isinstance(management, str)
            and re.fullmatch(r"[0-9]{12}", management)
        ):
            if account_id is not None:
                return "management" if account_id == management else "member"
            return "unknown"
    if data is not None:
        gaps.append("Malformed or incomplete organization and management account identifiers.")
    return "unknown"


def _identity_center(data: Any, scope: str, *, missing: bool, gaps: list[str]) -> dict:
    arns, complete = _arn_list(
        _field(data, "Instances"), "InstanceArn", r"arn:[^:]+:sso:::instance/\S+"
    )
    endpoint = _field(data, "endpoint_region")
    if (
        isinstance(data, Mapping)
        and "endpoint_region" in data
        and (
            not isinstance(endpoint, str) or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d+", endpoint)
        )
    ):
        gaps.append("Malformed Identity Center endpoint region.")
        endpoint = None
    if data is not None and not complete:
        gaps.append("Malformed Identity Center instance listing or instance ARN.")
    if missing:
        status = "not_collected"
    elif arns:
        status = "present"
    elif not complete:
        status = "unavailable"
    else:
        status = "visibility_limited" if scope == "member" else "none_visible"
    if scope == "member":
        gaps.append(
            "A member account listing does not establish visibility of the organization's instance."
        )
    elif scope == "unknown" and status == "none_visible":
        gaps.append(
            "Account scope is unknown; the listing does not establish organization-wide absence."
        )
    return {
        "status": status,
        "instance_arns": arns if complete or arns else None,
        "endpoint_region": endpoint,
        "account_scope": scope,
    }


def _credential_rows(data: Any, gaps: list[str]) -> Mapping:
    if data is None:
        return {}
    try:
        report = credential_report_rows(data)
    except TypeError:
        gaps.append("Malformed credential report: expected a list of rows.")
        return {}
    gaps.extend(
        f"{name}: {reason}"
        for name, reason in unusable_credential_entries(report)
        if name != ROOT_USER
    )
    return report.rows


def _user_authentication(report: Any, devices: Any, gaps: dict[str, list[str]]) -> dict:
    rows = _credential_rows(report, gaps[_REPORT])
    by_user = _field(devices, "by_user")
    if not isinstance(by_user, Mapping):
        if devices is not None:
            gaps[_DEVICES].append("Malformed MFA device evidence: expected a per-user device map.")
        by_user = {}
    users = {}
    for name in sorted((rows.keys() | by_user.keys()) - {ROOT_USER}):
        console = mfa_report = mfa_devices = None
        if name in rows:
            for field in ("password_enabled", "mfa_active"):
                try:
                    flag = report_bool(rows[name], field)
                except ValueError:
                    gaps[_REPORT].append(f"{name}: missing or malformed {field}.")
                    continue
                if field == "password_enabled":
                    console = flag
                else:
                    mfa_report = flag
        elif report is not None:
            gaps[_REPORT].append(f"{name}: no usable credential report row.")

        if name in by_user:
            listing = by_user[name]
            if isinstance(listing, _SEQUENCE) and all(
                isinstance(serial := _field(device, "SerialNumber"), str) and serial
                for device in listing
            ):
                mfa_devices = bool(listing)
            else:
                gaps[_DEVICES].append(f"{name}: malformed MFA device listing.")
        elif devices is not None and isinstance(_field(devices, "by_user"), Mapping):
            gaps[_DEVICES].append(f"{name}: no per-user MFA device listing.")

        signals = {flag for flag in (mfa_report, mfa_devices) if flag is not None}
        if len(signals) > 1:
            for key in (_REPORT, _DEVICES):
                gaps[key].append(f"{name}: stored MFA observations disagree.")
        users[name] = {
            "console_password_enabled": console,
            "mfa_active": next(iter(signals)) if len(signals) == 1 else None,
        }
    return users


def _has_selector(statement: Mapping, positive: str, negative: str) -> bool:
    fields = {positive, negative} & statement.keys()
    if len(fields) != 1:
        return False
    value = statement[next(iter(fields))]
    values = value if isinstance(value, _SEQUENCE) else (value,)
    return bool(values) and all(isinstance(item, str) and item for item in values)


def _deny_conditions(document: Any, owner: str, gaps: list[str]) -> Iterator[tuple[int, str]]:
    statements = _field(document, "Statement")
    if isinstance(statements, Mapping):
        statements = (statements,)
    if not isinstance(statements, _SEQUENCE) or not statements:
        gaps.append(f"{owner}: policy document unavailable or malformed.")
        return
    for index, statement in enumerate(statements):
        effect = _field(statement, "Effect")
        if effect not in ("Deny", "Allow"):
            gaps.append(f"{owner}: statement {index} has a missing or malformed effect.")
            continue
        if not _has_selector(statement, "Action", "NotAction") or not _has_selector(
            statement, "Resource", "NotResource"
        ):
            gaps.append(
                f"{owner}: statement {index} has a missing or malformed action or resource."
            )
            continue
        if effect != "Deny":
            continue
        condition = statement.get("Condition", {})
        if not isinstance(condition, Mapping) or not all(
            isinstance(values, Mapping) for values in condition.values()
        ):
            gaps.append(f"{owner}: statement {index} has a malformed condition.")
            continue
        for operator in ("Bool", "BoolIfExists"):
            for key, value in condition.get(operator, {}).items():
                if key.casefold() != _MFA_KEY:
                    continue
                values = value if isinstance(value, _SEQUENCE) else (value,)
                # A Deny on true is not a requirement, and Null tests existence,
                # not whether the request was authenticated with MFA.
                if not values or not all(
                    type(flag) is bool or (isinstance(flag, str) and flag in ("true", "false"))
                    for flag in values
                ):
                    gaps.append(f"{owner}: statement {index} has a malformed MFA condition value.")
                elif all(flag is False or flag == "false" for flag in values):
                    yield index, operator


def _managed_document(rows: Any, arn: str, *, aws_managed: bool) -> Any:
    if not isinstance(rows, _SEQUENCE):
        return None
    policies = [row for row in rows if _field(row, "Arn") == arn]
    if len(policies) != 1:
        return None
    policy = policies[0]
    if aws_managed:
        return policy.get("Document")
    versions = entity_list(policy, "PolicyVersionList") or ()
    default_id = policy.get("DefaultVersionId")
    if default_id is not None and (not isinstance(default_id, str) or not default_id):
        return None
    defaults = []
    for version in versions:
        if not isinstance(version, Mapping):
            return None
        marked = version.get("IsDefaultVersion")
        if default_id is None:
            if marked is True:
                defaults.append(version)
        elif version.get("VersionId") == default_id:
            if marked is False:
                return None
            defaults.append(version)
        elif marked is True:
            return None
    return defaults[0].get("Document") if len(defaults) == 1 else None


def _mfa_policy(auth: Any, load: Callable[[str], Any], gaps: dict[str, list[str]]) -> dict:
    matches = []
    managed_cache: dict[str, Any] = {}
    for kind in ("user", "group") if auth is not None else ():
        title = kind.title()
        section = f"{title}DetailList"
        try:
            entities = iter_entities(auth, [(section, f"{title}Name", kind)])
        except TypeError:
            gaps[_AUTH].append(f"Malformed authorization details: expected {section}.")
            continue
        for row in entities:
            entity = row.entity
            if entity is None:
                gaps[_AUTH].append(f"Malformed {kind} entry at position {row.position}.")
                continue
            for field, identifier in (
                (f"{title}PolicyList", "PolicyName"),
                ("AttachedManagedPolicies", "PolicyArn"),
            ):
                attachments = entity_list(entity, field)
                if attachments is None:
                    gaps[_AUTH].append(f"{row.resource_id}: malformed {field}.")
                    continue
                for attachment in attachments:
                    policy = _field(attachment, identifier)
                    if not isinstance(policy, str) or not policy:
                        gaps[_AUTH].append(f"{row.resource_id}: missing or malformed {identifier}.")
                        continue
                    inline = identifier == "PolicyName"
                    aws_managed = not inline and AWS_MANAGED_MARKER in policy
                    source = _MANAGED if aws_managed else _AUTH
                    if inline:
                        document = attachment.get("PolicyDocument")
                    else:
                        if policy not in managed_cache:
                            documents = load(_MANAGED) if aws_managed else _field(auth, "Policies")
                            managed_cache[policy] = _managed_document(
                                documents, policy, aws_managed=aws_managed
                            )
                        document = managed_cache[policy]
                    for index, operator in _deny_conditions(
                        document, f"{row.resource_id}, {policy}", gaps[source]
                    ):
                        matches.append(
                            {
                                "entity_type": kind,
                                "entity": row.name,
                                "policy": policy,
                                "policy_type": "inline" if inline else "managed",
                                "statement_index": index,
                                "operator": operator,
                            }
                        )
    complete = not (gaps[_AUTH] or gaps[_MANAGED])
    return {
        "status": "matches_found" if matches else "none_detected" if complete else "unknown",
        "coverage": "complete" if complete else "incomplete",
        "matches": matches,
    }


def _user_policy_routes(users: dict, auth: Any, policy: dict, gaps: dict[str, list[str]]) -> None:
    """Join saved group memberships to static policy signals, without inferring access."""
    groups: set[str] = set()
    membership: dict[str, list[str] | None] = {}
    if auth is not None:
        for kind in ("group", "user"):
            title = kind.title()
            section = f"{title}DetailList"
            try:
                rows = iter_entities(auth, [(section, f"{title}Name", kind)])
                for row in rows:
                    if row.entity is None:
                        continue
                    if kind == "group":
                        groups.add(row.name)
                    else:
                        listed = entity_list(row.entity, "GroupList")
                        if listed is None or any(not isinstance(item, str) for item in listed):
                            gaps[_AUTH].append(f"{row.resource_id}: malformed GroupList.")
                            membership[row.name] = None
                        else:
                            membership[row.name] = sorted(set(listed))
            except TypeError:
                gaps[_AUTH].append(f"Malformed authorization details: expected {section}.")
    for name, user in users.items():
        listed = membership.get(name)
        missing = listed is not None and any(group not in groups for group in listed)
        if missing:
            gaps[_AUTH].append(f"{name}: group membership has no readable group details.")
        user["groups"] = listed
        user["mfa_policy_coverage"] = (
            "complete"
            if listed is not None and not missing and policy["coverage"] == "complete"
            else "incomplete"
        )
        user["mfa_policy_matches"] = [
            {
                **match,
                "statement_number": match["statement_index"] + 1,
                "evidence_key": (
                    _MANAGED
                    if match["policy_type"] == "managed" and AWS_MANAGED_MARKER in match["policy"]
                    else _AUTH
                ),
            }
            for match in policy["matches"]
            if (match["entity_type"] == "user" and match["entity"] == name)
            or (match["entity_type"] == "group" and listed and match["entity"] in listed)
        ]


def authentication(entries: Mapping[str, EvidenceEntry], *, account_id: str | None = None) -> dict:
    """Return positive observations and explicit gaps; cite stored failures as well as data."""
    gaps: dict[str, list[str]] = defaultdict(list)
    used: dict[str, Any] = {}
    stored: list[str] = []

    def load(key: str) -> Any:
        if key not in used:
            entry = entries.get(key)
            used[key] = None
            if entry is None:
                gaps[key].append(
                    "Identity Center visibility was not collected. Take a new full snapshot."
                    if key == _INSTANCES
                    else "Evidence not collected."
                )
            else:
                stored.append(key)
                if entry.status is not CollectionStatus.collected:
                    gaps[key].append(f"Evidence unavailable: {entry.status.value}.")
                elif entry.data is None:
                    gaps[key].append("Malformed collected evidence: data is null.")
                else:
                    used[key] = entry.data
        return used[key]

    federation = _federation(load(_PROVIDERS), gaps[_PROVIDERS])
    scope = _account_scope(load(_ORG), account_id, gaps[_ORG])
    center = _identity_center(
        load(_INSTANCES), scope, missing=_INSTANCES not in entries, gaps=gaps[_INSTANCES]
    )
    users = _user_authentication(load(_REPORT), load(_DEVICES), gaps)
    policy = _mfa_policy(load(_AUTH), load, gaps)
    _user_policy_routes(users, load(_AUTH), policy, gaps)
    console = [name for name, user in users.items() if user["console_password_enabled"] is True]
    return {
        "federation": federation,
        "identity_center": center,
        "users": users,
        "console_users": console,
        "console_users_without_mfa": [
            name for name in console if users[name]["mfa_active"] is False
        ],
        "console_users_unknown_mfa": [
            name for name in console if users[name]["mfa_active"] is None
        ],
        "mfa_policy": policy,
        "evidence_keys": stored,
        "gaps": {key: reasons for key, reasons in gaps.items() if reasons},
        "limitations": [
            "Provider registration does not prove sign-in usage or MFA at the identity provider.",
            "Identity Center results cover only the caller and endpoint, not other regions.",
            "The credential report can be up to four hours older than the snapshot.",
            "Policy matches do not prove effective MFA enforcement for any identity.",
        ],
    }
