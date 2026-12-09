"""Helpers for reasoning about IAM role trust policies."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.conditions import (
    ConditionMode,
    evaluate_condition,
    has_concrete_condition_restriction,
)
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.policy import PolicyError, parse_policy

_ACCOUNT_ID = re.compile(r"^\d{12}$")
_RESTRICTING_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "sts:externalid",
}
_PUBLIC_FEDERATED_IDP_RESTRICTION_KEYS = {
    "accounts.google.com": "accounts.google.com:aud",
    "graph.facebook.com": "graph.facebook.com:app_id",
    "www.amazon.com": "www.amazon.com:app_id",
    "cognito-identity.amazonaws.com": "cognito-identity.amazonaws.com:aud",
}


@dataclass(frozen=True, slots=True)
class Principal:
    kind: str
    value: str
    negated: bool = False


def extract_principals(trust: dict[str, Any] | str) -> tuple[Principal, ...]:
    """Extract AWS, Service, Federated, CanonicalUser, and wildcard principals."""
    document = parse_policy(trust)
    found: list[Principal] = []
    for statement in document["Statement"]:
        for field, negated in (("Principal", False), ("NotPrincipal", True)):
            for kind, values in statement.get(field, {}).items():
                for value in values:
                    found.append(Principal(kind, value, negated))
    return tuple(found)


def principals(trust: dict[str, Any] | str) -> tuple[Principal, ...]:
    """Alias for extract_principals."""
    return extract_principals(trust)


def _account_from_arn(value: str) -> str | None:
    if _ACCOUNT_ID.fullmatch(value):
        return value
    if value.startswith("arn:"):
        parts = value.split(":", 5)
        if len(parts) > 4 and _ACCOUNT_ID.fullmatch(parts[4]):
            return parts[4]
    return None


def cross_account_principals(trust: dict[str, Any] | str, account_id: str) -> tuple[Principal, ...]:
    """Return AWS account principals external to account_id, conservatively."""
    if not _ACCOUNT_ID.fullmatch(account_id):
        raise ValueError("account_id must contain exactly 12 digits")
    result = []
    for principal in extract_principals(trust):
        if principal.kind.casefold() != "aws":
            continue
        account = _account_from_arn(principal.value)
        if principal.value == "*" or account is None or account != account_id:
            result.append(principal)
    return tuple(result)


def has_cross_account_principal(trust: dict[str, Any] | str, account_id: str) -> bool:
    """Return whether the trust mentions a possibly external AWS principal."""
    return bool(cross_account_principals(trust, account_id))


def _has_structural_restriction(condition: Mapping[str, Any]) -> bool:
    return has_concrete_condition_restriction(condition, _RESTRICTING_KEYS)


def _has_federated_audience_restriction(condition: Mapping[str, Any], provider: str) -> bool:
    key = _PUBLIC_FEDERATED_IDP_RESTRICTION_KEYS[provider.casefold()]
    return has_concrete_condition_restriction(condition, {key})


#: The STS actions that let a principal take a role at all. A trust policy that
#: grants any of them to ``*`` is public, whatever else it names.
ASSUME_ACTIONS = (
    "sts:AssumeRole",
    "sts:AssumeRoleWithWebIdentity",
    "sts:AssumeRoleWithSAML",
)


def _grants_action(patterns: Iterable[str], action: str, *, negated: bool) -> bool:
    """Whether one action is granted by an Action or NotAction pattern list."""
    matches = [action_matches(pattern, action) for pattern in patterns]
    return not any(matches) if negated else any(matches)


def _statement_grants_assumption(statement: Mapping[str, Any]) -> bool:
    """Whether a statement lets someone take the role through any assume action.

    NotAction is an exclusion list, so the statement grants an action exactly
    when that action matches none of its patterns: it has to hold for every
    assume action at once before the statement stops granting assumption.
    """
    if "Action" in statement:
        return any(
            _grants_action(statement["Action"], action, negated=False) for action in ASSUME_ACTIONS
        )
    return any(
        _grants_action(statement.get("NotAction", ()), action, negated=True)
        for action in ASSUME_ACTIONS
    )


def is_publicly_assumable(
    trust: dict[str, Any] | str, context: Mapping[str, Any] | None = None
) -> bool:
    """Return true for an Allow trust that is public or cannot be proven scoped.

    Positive equality/like Conditions on organization/account/source identifiers
    or ExternalId are treated as trust restrictions. Unknown conditions fail
    closed toward public exposure, so unsupported syntax never becomes a pass.
    """
    try:
        document = parse_policy(trust)
    except PolicyError:
        return True
    for statement in document["Statement"]:
        if statement["Effect"] != "Allow" or not _statement_grants_assumption(statement):
            continue
        principals_doc = statement.get("Principal", {})
        aws_values = [
            value
            for kind, items in principals_doc.items()
            if kind.casefold() in {"aws", "*"}
            for value in items
        ]
        federated_values = [
            value
            for kind, items in principals_doc.items()
            if kind.casefold() == "federated"
            for value in items
        ]
        condition = statement.get("Condition")
        result = evaluate_condition(condition, context, mode=ConditionMode.POSTURE)
        if result.status is DecisionStatus.NOT_ALLOWED:
            continue
        if result.is_unknown:
            return True
        if "*" in aws_values:
            if condition and _has_structural_restriction(condition):
                continue
            return True
        public_federated = [
            value
            for value in federated_values
            if value.casefold() in _PUBLIC_FEDERATED_IDP_RESTRICTION_KEYS
        ]
        if public_federated:
            if condition and all(
                _has_federated_audience_restriction(condition, provider)
                for provider in public_federated
            ):
                continue
            return True
        if not aws_values:
            # An Allow NotPrincipal statement is broad except for exclusions.
            excluded = statement.get("NotPrincipal", {})
            excluded_values = [value for items in excluded.values() for value in items]
            if not excluded_values or "*" in excluded_values:
                continue
            if condition and _has_structural_restriction(condition):
                continue
            return True
    return False
