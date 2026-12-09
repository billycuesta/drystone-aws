"""Evaluate the supported AWS IAM Condition operators.

Semantics follow the AWS IAM User Guide:
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
Missing-key, IfExists, and Null behavior follows the condition-operators page.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from drystone.facts.iam.decision import (
    ALLOW,
    NOT_ALLOWED,
    ConditionGate,
    Decision,
    DecisionStatus,
    unknown,
)
from drystone.facts.iam.iam_glob import iam_glob_match


class ConditionMode(StrEnum):
    """REQUEST is exact for a supplied context; POSTURE asks if a request exists."""

    REQUEST = "request"
    POSTURE = "posture"


_MISSING = object()


_STRING = {
    "StringEquals": (False, False),
    "StringNotEquals": (True, False),
    "StringEqualsIgnoreCase": (False, True),
    "StringNotEqualsIgnoreCase": (True, True),
    "StringLike": (False, False),
    "StringNotLike": (True, False),
}
_NUMERIC = {
    "NumericEquals": ("eq", False),
    "NumericNotEquals": ("eq", True),
    "NumericLessThan": ("lt", False),
    "NumericLessThanEquals": ("le", False),
    "NumericGreaterThan": ("gt", False),
    "NumericGreaterThanEquals": ("ge", False),
}
_DATE = {
    "DateEquals": ("eq", False),
    "DateNotEquals": ("eq", True),
    "DateLessThan": ("lt", False),
    "DateLessThanEquals": ("le", False),
    "DateGreaterThan": ("gt", False),
    "DateGreaterThanEquals": ("ge", False),
}
_ARN = {
    "ArnEquals": (False, True),
    "ArnLike": (False, True),
    "ArnNotEquals": (True, True),
    "ArnNotLike": (True, True),
}
_KNOWN_BASES = (
    set(_STRING)
    | set(_NUMERIC)
    | set(_DATE)
    | set(_ARN)
    | {
        "Bool",
        "IpAddress",
        "NotIpAddress",
        "Null",
    }
)
_NEGATED_BASES = {
    "StringNotEquals",
    "StringNotEqualsIgnoreCase",
    "StringNotLike",
    "NumericNotEquals",
    "DateNotEquals",
    "ArnNotEquals",
    "ArnNotLike",
    "NotIpAddress",
}


def _values(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def _context_lookup(context: Mapping[str, Any], key: str) -> tuple[bool, Any]:
    """Whether a request context carries a value for this key.

    A stored None means "the request has no value for this key", which is what an
    absent context key means in AWS: a long-term access key request carries no
    aws:MultiFactorAuthPresent at all, so it must not be read as present.
    """
    present_value: Any = _MISSING
    for candidate, value in context.items():
        if isinstance(candidate, str) and candidate.casefold() == key.casefold():
            present_value = value
    if present_value is _MISSING or present_value is None:
        return False, None
    return True, present_value


def _to_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError("date value must be an ISO-8601 string or datetime")
    if result.tzinfo is None:
        result = result.replace(tzinfo=UTC)
    return result.astimezone(UTC)


def _ordered_compare(left: Any, right: Any, operator: str) -> bool:
    return {
        "eq": left == right,
        "lt": left < right,
        "le": left <= right,
        "gt": left > right,
        "ge": left >= right,
    }[operator]


def _compare_one(base: str, actual: Any, expected: Any) -> bool:
    if "$" + "{" in str(expected):
        raise NotImplementedError("policy variables in Condition values are unsupported")
    if base in _STRING:
        negated, ignore_case = _STRING[base]
        left, right = str(actual), str(expected)
        if ignore_case:
            left, right = left.casefold(), right.casefold()
        matched = (
            iam_glob_match(right, left)
            if base in ("StringLike", "StringNotLike")
            else left == right
        )
        return not matched if negated else matched
    if base in _NUMERIC:
        operator, negated = _NUMERIC[base]
        matched = _ordered_compare(float(actual), float(expected), operator)
        return not matched if negated else matched
    if base in _DATE:
        operator, negated = _DATE[base]
        matched = _ordered_compare(_to_datetime(actual), _to_datetime(expected), operator)
        return not matched if negated else matched
    if base in _ARN:
        negated, like = _ARN[base]
        left, right = str(actual), str(expected)
        matched = iam_glob_match(right, left) if like else left == right
        return not matched if negated else matched
    if base == "Bool":
        return str(actual).casefold() == str(expected).casefold()
    if base in ("IpAddress", "NotIpAddress"):
        matched = ipaddress.ip_address(str(actual)) in ipaddress.ip_network(
            str(expected), strict=False
        )
        return not matched if base == "NotIpAddress" else matched
    raise NotImplementedError(f"unsupported condition operator {base}")


def _operator_parts(operator: str) -> tuple[str | None, str, bool]:
    qualifier = None
    base = operator
    if ":" in operator:
        qualifier, base = operator.split(":", 1)
        if qualifier not in {"ForAnyValue", "ForAllValues"}:
            return None, base, False
    if_exists = base.endswith("IfExists")
    if if_exists:
        base = base[: -len("IfExists")]
    return qualifier, base, if_exists


def _match_condition_value(
    operator: str, expected_values: Any, context_value: Any, present: bool
) -> bool:
    qualifier, base, if_exists = _operator_parts(operator)
    if qualifier is None and ":" in operator:
        raise NotImplementedError(f"unsupported set qualifier in {operator}")
    if base not in _KNOWN_BASES:
        raise NotImplementedError(f"unsupported condition operator {operator}")
    if base == "Null":
        if qualifier:
            raise NotImplementedError("set qualifiers are not supported with Null")
        requested = [str(v).casefold() == "true" for v in _values(expected_values)]
        is_null = not present or context_value is None
        return any(is_null == value for value in requested)
    if not present:
        if if_exists:
            return True
        if qualifier == "ForAllValues":
            # AWS defines ForAllValues over an empty set as true.
            return True
        if qualifier == "ForAnyValue":
            return False
        # Negated operators match when the request context key is absent.
        return base in _NEGATED_BASES

    actual_values = _values(context_value)
    expected = _values(expected_values)
    if not expected:
        return False
    if qualifier is None and len(actual_values) > 1:
        raise NotImplementedError("multivalued request keys require ForAnyValue or ForAllValues")
    negated = base in _NEGATED_BASES
    comparisons = [
        all(_compare_one(base, actual, permitted) for permitted in expected)
        if negated
        else any(_compare_one(base, actual, permitted) for permitted in expected)
        for actual in actual_values
    ]
    if qualifier == "ForAllValues":
        return all(comparisons)
    if qualifier == "ForAnyValue":
        return any(comparisons)
    # AWS evaluates policy values as OR for positive operators and NOR for
    # negated operators. The latter uses all() above.
    return any(comparisons)


def _has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def concrete_condition_restriction_gap(key: str, value: str) -> str | None:
    """Return why a condition value fails to pin an identity, or None when concrete."""
    normalized = key.casefold()
    if not value:
        return f"empty value on {key}"
    if normalized in {
        "aws:principalaccount",
        "aws:sourceaccount",
        "aws:principalorgid",
        "aws:sourceorgid",
        "sts:externalid",
    }:
        if _has_wildcard(value):
            return f"wildcard value {value!r} on {key}"
        return None
    if normalized in {"aws:principalorgpaths", "aws:sourceorgpaths"}:
        prefix = value.split("*", 1)[0].split("?", 1)[0]
        if not (value.startswith("o-") and "/" in prefix):
            return f"{key} {value!r} does not start with a literal organization id"
        return None
    if normalized in {"aws:principalarn", "aws:sourcearn"}:
        if not value.startswith("arn:"):
            return f"{key} {value!r} is not an ARN and matches no source"
        parts = value.split(":", 5)
        if len(parts) != 6:
            return f"{key} {value!r} is not a well-formed ARN and matches no source"
        account, resource = parts[4], parts[5]
        if _has_wildcard(account):
            return f"{key} {value!r} leaves the source account unrestricted"
        if account == "" and set(resource) <= {"*", "?"}:
            return f"{key} {value!r} names no account and no resource"
        return None
    if _has_wildcard(value):
        return f"wildcard value {value!r} on {key}"
    return None


def concrete_condition_operator_gap(operator: str, key: str) -> str | None:
    """Return why an operator form cannot be a concrete positive restriction."""
    qualifier, base, if_exists = _operator_parts(operator)
    if qualifier == "ForAllValues":
        return f"vacuous ForAllValues operator {operator!r} on {key}"
    if if_exists:
        return f"{key} with non-restricting operator {operator!r}"
    if base in _NEGATED_BASES:
        return f"negated operator {operator!r} on {key}"
    if base not in {
        "StringEquals",
        "StringEqualsIgnoreCase",
        "StringLike",
        "ArnEquals",
        "ArnLike",
    }:
        return f"operator {operator!r} on {key} does not fix a value"
    return None


def _is_concrete_restriction_value(key: str, value: str) -> bool:
    return concrete_condition_restriction_gap(key, value) is None


def has_concrete_condition_restriction(
    condition: Mapping[str, Any] | None,
    keys: set[str] | frozenset[str],
) -> bool:
    """Return whether a Condition contains a concrete positive restriction.

    This helper is intentionally stricter than request evaluation: it answers
    whether a trust/deputy-style static condition pins a caller identity. Negated
    operators, IfExists forms, ForAllValues, and wildcard identity values do not
    restrict the caller set.
    """
    if not isinstance(condition, Mapping):
        return False
    normalized_keys = {key.casefold() for key in keys}
    for operator, key_values in condition.items():
        if not isinstance(operator, str) or not isinstance(key_values, Mapping):
            continue
        if concrete_condition_operator_gap(operator, operator):
            continue
        for key, raw_values in key_values.items():
            if not isinstance(key, str) or key.casefold() not in normalized_keys:
                continue
            values = _values(raw_values)
            if values and all(
                isinstance(value, str) and _is_concrete_restriction_value(key, value)
                for value in values
            ):
                return True
    return False


def evaluate_condition(
    condition: Mapping[str, Any] | None,
    context: Mapping[str, Any] | None = None,
    *,
    mode: ConditionMode = ConditionMode.REQUEST,
    fixed_absent: Iterable[str] = (),
    conservative_unfixed: bool = False,
) -> Decision:
    """Evaluate a Condition in request or posture mode.

    Multiple values in a policy condition are ORed for positive operators and
    NORed for negated operators. Set qualifiers aggregate request values as
    AWS specifies: Any=any member, All=every member (including true for an
    empty set). Unknown operators and unsupported policy variables produce
    UNKNOWN with a reason.

    REQUEST mode is AWS request semantics: a missing key makes positive
    conditions false and negated conditions true (unless IfExists/Null applies).
    POSTURE mode instead asks whether some request could satisfy the condition.
    Only keys explicitly present in context are fixed and evaluated; all other
    keys are assumed satisfiable and returned in Decision.gated_by. A condition
    on an unfixed key can therefore never make a posture evaluation NOT_ALLOWED:
    the requester is the one who chooses that value. This mode is for static
    findings, never for authorizing a concrete request.

    ``fixed_absent`` names keys a scenario deliberately holds absent - the
    no-MFA request, for instance. Those are not "chosen by the requester" and so
    are evaluated like REQUEST mode instead of becoming gates.
    """
    if not condition:
        return ALLOW
    if not isinstance(condition, Mapping):
        return unknown("Condition must be an object")
    request_context = context or {}
    fixed_missing = {str(key).casefold() for key in fixed_absent}
    try:
        gates: list[ConditionGate] = []
        for operator, key_values in condition.items():
            if not isinstance(operator, str) or not isinstance(key_values, Mapping):
                return unknown("Condition operators must map context keys to values")
            qualifier, base, _ = _operator_parts(operator)
            if (":" in operator and qualifier is None) or base not in _KNOWN_BASES:
                return unknown(f"unsupported condition operator: {operator}")
            for key, expected in key_values.items():
                if not isinstance(key, str):
                    return unknown("Condition context keys must be strings")
                expected_items = _values(expected)
                if not expected_items or any(
                    not isinstance(item, (str, int, float, bool)) for item in expected_items
                ):
                    return unknown(f"invalid values for condition key {key}")
                if base in {"Bool", "Null"} and any(
                    str(item).casefold() not in {"true", "false"} for item in expected_items
                ):
                    return unknown(f"{base} values must be true or false")
                if any("${" in str(item) for item in expected_items):
                    return unknown("policy variables in Condition values are unsupported")
                present, actual = _context_lookup(request_context, key)
                if mode is ConditionMode.POSTURE and not present:
                    if key.casefold() in fixed_missing:
                        # The scenario fixed this key as absent, so AWS request
                        # semantics decide it: IfExists and Null pass, a positive
                        # comparison fails, a negated one holds.
                        if not _match_condition_value(operator, expected, actual, present):
                            return NOT_ALLOWED
                        continue
                    # The requester chooses an unfixed key, so no condition on it
                    # can make the statement unsatisfiable. Negated operators,
                    # ForAllValues and IfExists forms pass for some request anyway
                    # and are not restrictions worth annotating; everything else
                    # becomes a gate. None of them may return NOT_ALLOWED here.
                    if (
                        base in _NEGATED_BASES
                        or qualifier == "ForAllValues"
                        or operator.endswith("IfExists")
                    ):
                        if conservative_unfixed:
                            gate_value = (
                                tuple(expected_items) if isinstance(expected, list) else expected
                            )
                            gates.append((operator, key, gate_value))
                        continue
                    gate_value = tuple(expected_items) if isinstance(expected, list) else expected
                    gates.append((operator, key, gate_value))
                    continue
                if not _match_condition_value(operator, expected, actual, present):
                    return NOT_ALLOWED
        return Decision(DecisionStatus.ALLOW, gated_by=tuple(gates))
    except (ValueError, TypeError, NotImplementedError, OverflowError) as exc:
        return unknown(f"cannot evaluate Condition: {exc}")


#: Context keys the MFA scenarios fix, so a condition on nothing else can be
#: decided per scenario instead of being treated as avoidable.
MFA_CONTEXT_KEYS = frozenset({"aws:multifactorauthpresent", "aws:multifactorauthage"})


def has_condition(statement: Mapping[str, Any]) -> bool:
    """Whether a statement carries a Condition that AWS actually evaluates.

    An empty ``Condition`` block is not a condition: the statement applies to every
    request, exactly as if the key were absent. So a missing or null key and an empty
    mapping answer False, while anything else answers True - including a malformed
    value, which must not let a Deny cancel a grant the libs cannot read.
    """
    condition = statement.get("Condition")
    if condition is None:
        return False
    if isinstance(condition, Mapping):
        return bool(condition)
    return True


def condition_context_keys(condition: Mapping[str, Any]) -> set[str]:
    """Every context key named by one Condition block, case folded."""
    keys: set[str] = set()
    for values in condition.values():
        if isinstance(values, Mapping):
            keys.update(str(key).casefold() for key in values)
    return keys


def is_mfa_only_condition(condition: Mapping[str, Any]) -> bool:
    """Whether a Condition keys only on the MFA context the scenarios vary.

    The "enforce MFA" statement is written entirely in those keys, so the scenario
    being asked about settles it: it moves a finding to only_with_mfa rather than
    cancelling it, which stays true of every other conditional Deny.
    """
    keys = condition_context_keys(condition)
    return bool(keys) and keys <= MFA_CONTEXT_KEYS
