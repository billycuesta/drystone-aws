"""Inventory role trust statements as saved configuration, not authorization decisions."""

import json
import re
from collections.abc import Collection, Mapping

from drystone.ai.safety import mask_credentials
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.conditions import _KNOWN_BASES, _operator_parts
from drystone.facts.iam.external_access import _ROLE, AUTH, _account_scope, _raw_statements
from drystone.facts.iam.iam_entities import iter_entities
from drystone.facts.iam.policy import PolicyError, parse_policy
from drystone.facts.iam.trust import ASSUME_ACTIONS

FACT = "drystone.facts.iam.role_trust:role_trust"
EVIDENCE_KEYS = (AUTH,)
_TRUST_ACTIONS = (*ASSUME_ACTIONS, "sts:TagSession", "sts:SetSourceIdentity")
_ACTION_PATTERN = re.compile(r"[A-Za-z0-9*?-]+:[A-Za-z0-9*?]+")
_PRINCIPAL_KINDS = {"AWS": "AWS", "Service": "service", "Federated": "federated"}
_SCOPE = (
    "Saved role trust policy declarations only. Role and statement indexes are zero-based. "
    "An AWS account ID or account root ARN denotes account-level scope, not just the root user "
    "or access by every identity. Conditions are declared scope, not verified account membership "
    "or provider attribution. Allow and Deny are reported separately; effective access is not "
    "evaluated."
)


def _values(value):
    return value if isinstance(value, (list, tuple)) else (value,)


def _principal(kind, value, owner, gaps):
    if kind not in _PRINCIPAL_KINDS:
        gaps.append("Unsupported Principal type; scope is unresolved.")
        return {"kind": kind, "value": value}
    if value == "*":
        return {"kind": "wildcard", "value": value}
    row = {"kind": _PRINCIPAL_KINDS[kind], "value": value}
    if kind == "AWS":
        # A bare account ID takes the role's partition. An ARN specifies its own.
        scope = _account_scope(value, owner[0] if owner is not None else "")
        if scope is None:
            gaps.append("Unrecognized AWS principal format; account scope is unresolved.")
        else:
            account_level = value == scope[1] or value.split(":", 5)[-1] == "root"
            row["kind"] = "account" if account_level else "named identity"
            row["account_id"] = scope[1]
            if scope[0]:
                row["partition"] = scope[0]
            if owner is not None:
                row["account_scope"] = "same-account" if scope == owner else "cross-account"
    return row


def _principals(value, owner, gaps):
    # Read principal types independently so an unreadable member cannot hide a wildcard.
    entries = value if isinstance(value, Mapping) else {"AWS": value}
    principals = []
    for kind, raw in entries.items():
        values = _values(raw)
        if not values or any(not isinstance(v, str) or not v.strip() for v in values):
            gaps.append("Malformed Principal entry; some principals could not be read.")
        principals.extend(
            _principal(kind, value, owner, gaps)
            for value in values
            if isinstance(value, str) and value.strip()
        )
    if not principals:
        gaps.append("No readable principal declared.")
    return principals


def _condition_value(key, value):
    # ExternalId values were never exposed by the phase 4 fact. Also apply the
    # existing detector per scalar so secret-named arrays retain their key context.
    if key.casefold() == "sts:externalid" or mask_credentials(json.dumps({key: value}))[1]:
        return "[REDACTED]"
    return value


def _conditions(condition, gaps):
    if not isinstance(condition, Mapping) or not condition:
        gaps.append("Malformed Condition: expected a non-empty object; scope is unresolved.")
        return None
    declared = {}
    for operator, tests in condition.items():
        qualifier, base, if_exists = _operator_parts(operator)
        if (
            base not in _KNOWN_BASES
            or (":" in operator and qualifier is None)
            or (base == "Null" and (qualifier or if_exists))
        ):
            gaps.append("Unsupported Condition operator; scope is unresolved.")
        declared[operator] = readable = {}
        if not isinstance(tests, Mapping) or not tests:
            gaps.append("Malformed Condition operator body; scope is unresolved.")
            continue
        for key, raw in tests.items():
            values = _values(raw)
            if (
                not key.strip()
                or not values
                or any(not isinstance(v, (str, bool, int, float)) for v in values)
            ):
                gaps.append("Malformed Condition key or value; scope is unresolved.")
                continue
            if any(isinstance(v, str) and "${" in v for v in values):
                gaps.append("Condition contains a policy variable; scope is unresolved.")
            masked = [_condition_value(key, v) for v in values]
            if all(v == "[REDACTED]" for v in masked):
                readable[key] = "[REDACTED]"
            else:
                readable[key] = masked if isinstance(raw, (list, tuple)) else masked[0]
    return declared


def _statement(raw, index, owner):
    if not isinstance(raw, Mapping):
        raise PolicyError("Malformed trust statement: expected an object.")
    # Normalize the action and resource fields without losing the statement if
    # Condition is unsupported or part of the principal declaration is malformed.
    fields = {k: v for k, v in raw.items() if k not in {"Condition", "Principal", "NotPrincipal"}}
    statement = parse_policy({"Statement": fields})["Statement"][0]
    action_field = "Action" if "Action" in statement else "NotAction"
    actions = statement[action_field]
    if not actions or any(p != "*" and not _ACTION_PATTERN.fullmatch(p) for p in actions):
        raise PolicyError("Malformed action pattern or empty action list.")
    if action_field == "Action" and not any(
        action_matches(p, action) for p in actions for action in _TRUST_ACTIONS
    ):
        return None

    row = {
        "statement_index": index,
        "effect": statement["Effect"],
        "action_field": action_field,
        "actions": actions,
    }
    gaps = []
    if isinstance(sid := statement.get("Sid"), str) and sid:
        row["sid"] = sid
    if action_field == "NotAction":
        gaps.append("NotAction exclusions are shown without resolving their scope.")
    principal_fields = [field for field in ("Principal", "NotPrincipal") if field in raw]
    if len(principal_fields) != 1:
        gaps.append("Expected exactly one of Principal or NotPrincipal.")
    if principal_fields:
        field = principal_fields[0]
        row["principal_field"] = field
        row["principals"] = _principals(raw[field], owner, gaps)
        if "NotPrincipal" in raw:
            gaps.append("NotPrincipal exclusions are shown without resolving their scope.")
            if field != "NotPrincipal":
                row["excluded_principals"] = _principals(raw["NotPrincipal"], owner, gaps)
    for field in ("Resource", "NotResource"):
        if field in statement:
            row[field] = statement[field]
            gaps.append(f"Unexpected {field} in a role trust statement; scope is unresolved.")
    if "Condition" in raw:
        row["condition"] = _conditions(raw["Condition"], gaps)
    if gaps:
        row["gaps"] = list(dict.fromkeys(gaps))
    return row


def _role(row, gaps):
    location = f"RoleDetailList[{row.position}] ({row.name})"
    arn = row.entity.get("Arn")
    match = _ROLE.fullmatch(arn) if isinstance(arn, str) else None
    owner = match.group(1, 2) if match and match[3].rsplit("/", 1)[-1] == row.name else None
    result = {
        "role_index": row.position,
        "role_name": row.name,
        "role_arn": arn if isinstance(arn, str) else None,
        "evidence_key": AUTH,
        "statements": [],
    }
    start = len(gaps)
    if owner is None:
        gaps.append(f"{location}: missing or malformed role ARN; owner account is unknown.")
    else:
        result["role_partition"], result["role_account_id"] = owner
    try:
        statements = _raw_statements(row.entity.get("AssumeRolePolicyDocument"))
    except (ValueError, RecursionError):
        gaps.append(f"{location}: missing or malformed AssumeRolePolicyDocument.")
        return {**result, "policy_status": "unavailable"}
    for index, raw in enumerate(statements):
        statement_location = f"{location} Statement[{index}]"
        try:
            observation = _statement(raw, index, owner)
        except PolicyError as exc:
            gaps.append(f"{statement_location}: {exc}")
            continue
        if observation is not None:
            result["statements"].append(observation)
            gaps.extend(f"{statement_location}: {reason}" for reason in observation.get("gaps", ()))
    result["policy_status"] = "partial" if len(gaps) != start else "reviewed"
    if result["policy_status"] == "reviewed" and not result["statements"]:
        result["observation"] = "No relevant trust statements observed."
    return result


def role_trust(
    entries: Mapping[str, EvidenceEntry], *, unverified_sources: Collection[str] = ()
) -> dict:
    """Describe the roles and independently readable trust statements in saved IAM evidence."""
    gaps, roles = [], []
    entry = entries.get(AUTH)
    if AUTH in unverified_sources:
        gaps.append("Saved source could not be verified.")
    elif entry is None:
        gaps.append("Evidence not collected.")
    elif entry.status is not CollectionStatus.collected:
        gaps.append(f"Evidence unavailable: {entry.status.value}.")
    else:
        try:
            rows = iter_entities(entry.data, [("RoleDetailList", "RoleName", "role")])
        except TypeError:
            gaps.append("Missing or malformed RoleDetailList: expected a list.")
        else:
            for row in rows:
                if row.readable:
                    roles.append(_role(row, gaps))
                else:
                    gaps.append(f"Malformed RoleDetailList entry at index {row.position}.")
    return {
        "scope": _SCOPE,
        "coverage": "incomplete" if gaps else "complete",
        "roles": roles,
        "evidence_keys": [AUTH] if entry is not None and AUTH not in unverified_sources else [],
        "gaps": {AUTH: gaps} if gaps else {},
    }
