"""Evaluate IAM policy documents for one request."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.conditions import ConditionMode, evaluate_condition
from drystone.facts.iam.decision import (
    ALLOW,
    DENY,
    NOT_ALLOWED,
    ConditionGate,
    Decision,
    DecisionStatus,
    unknown,
)
from drystone.facts.iam.iam_glob import iam_glob_has_policy_variable, iam_glob_match
from drystone.facts.iam.policy import PolicyError, parse_policy

__all__ = [
    "ConditionMode",
    "Decision",
    "DecisionStatus",
    "effective_actions_allowed",
    "evaluate",
]


def _resource_selector_matches(
    patterns: Iterable[str], resource: str
) -> tuple[bool | None, str | None]:
    """Return the match, or None and the reason it is uncertain."""
    reason = None
    for pattern in patterns:
        has_variable = iam_glob_has_policy_variable(pattern)
        if not has_variable and iam_glob_match(pattern, resource):
            return True, None
        # Match the phase 5 scope-gap test in broad_permissions_fact._statement.
        if pattern != "*" and pattern.count(":") < 5:
            reason = "resource selector is an incomplete ARN"
        elif reason is None and has_variable:
            reason = "resource selector uses an unresolved policy variable"
    return (None, reason) if reason else (False, None)


_PRINCIPAL_TYPES = frozenset({"aws", "service", "federated", "canonicaluser"})


def _principal_account(value: str) -> str | None:
    if len(value) == 12 and value.isdigit():
        return value
    parts = value.split(":", 5)
    if (
        len(parts) == 6
        and parts[0] == "arn"
        and parts[2].casefold() in {"iam", "sts"}
        and len(parts[4]) == 12
        and parts[4].isdigit()
    ):
        return parts[4]
    return None


def _principal_selector_error(principals: Any) -> str | None:
    if not isinstance(principals, Mapping) or not principals:
        return "Principal selector must be a non-empty object"
    for kind, values in principals.items():
        if not isinstance(kind, str):
            return "Principal selector types must be strings"
        if kind.casefold() not in _PRINCIPAL_TYPES:
            return f"unsupported Principal type: {kind}"
        if not isinstance(values, (list, tuple)) or not values:
            return f"Principal selector {kind} must contain values"
        if any(not isinstance(value, str) or not value for value in values):
            return f"Principal selector {kind} contains an invalid value"
    return None


def _principal_matches(principals: Any, principal: str, principal_type: str) -> bool:
    if not isinstance(principals, Mapping):
        return False
    requested_type = principal_type.casefold()
    principal_account = _principal_account(principal)
    for kind, values in principals.items():
        if not isinstance(kind, str) or not isinstance(values, (list, tuple)):
            continue
        same_type = kind.casefold() == requested_type
        for pattern in values:
            if not isinstance(pattern, str):
                continue
            if not same_type:
                continue
            if pattern == "*":
                return True
            if iam_glob_match(pattern, principal):
                return True
            if requested_type == "aws":
                pattern_account = _principal_account(pattern)
                if principal_account and pattern_account == principal_account:
                    if pattern.isdigit() or pattern.split(":", 5)[-1].casefold() == "root":
                        return True
    return False


def _statement_applies(
    statement: Mapping[str, Any],
    action: str,
    resource: str,
    context: Mapping[str, Any],
    principal: str | None,
    principal_type: str,
    condition_mode: ConditionMode,
    implicit_resource: bool,
    effect: str,
) -> tuple[bool, bool, str | None, tuple[ConditionGate, ...]]:
    actions = statement.get("Action")
    not_actions = statement.get("NotAction")
    if actions is not None:
        action_match = any(action_matches(pattern, action) for pattern in actions)
    else:
        action_match = not any(action_matches(pattern, action) for pattern in not_actions)
    if not action_match:
        return False, False, None, ()

    resources = statement.get("Resource")
    not_resources = statement.get("NotResource")
    resource_reason = None
    if resources is not None:
        resource_match, resource_reason = _resource_selector_matches(resources, resource)
    elif not_resources is not None:
        excluded, resource_reason = _resource_selector_matches(not_resources, resource)
        resource_match = None if excluded is None else not excluded
    elif implicit_resource:
        resource_match = True
    else:
        return False, True, "statement has no Resource or NotResource", ()
    if resource_match is False:
        return False, False, None, ()

    if principal is not None:
        has_principal = "Principal" in statement
        has_not_principal = "NotPrincipal" in statement
        if has_principal and has_not_principal:
            return False, True, "statement contains both Principal and NotPrincipal", ()
        if not has_principal and not has_not_principal:
            return False, True, "resource-policy statement has no Principal selector", ()
        if principal_type.casefold() not in _PRINCIPAL_TYPES:
            return False, True, f"unsupported requested principal type: {principal_type}", ()
        selector_field = "Principal" if has_principal else "NotPrincipal"
        selector = statement[selector_field]
        if selector_error := _principal_selector_error(selector):
            return False, True, selector_error, ()
        matches = _principal_matches(selector, principal, principal_type)
        if has_principal and not matches:
            return False, False, None, ()
        if has_not_principal and matches:
            return False, False, None, ()

    condition_result = evaluate_condition(
        statement.get("Condition"),
        context,
        mode=condition_mode,
        conservative_unfixed=effect == "Deny",
    )
    if condition_result.status is DecisionStatus.NOT_ALLOWED:
        return False, False, None, ()
    if resource_match is None:
        return False, True, resource_reason, ()
    if condition_result.status is DecisionStatus.ALLOW:
        return True, False, None, condition_result.gated_by
    return False, True, condition_result.reason, ()


def evaluate(
    policies: Iterable[dict[str, Any] | str],
    action: str,
    resource: str = "*",
    context: Mapping[str, Any] | None = None,
    *,
    principal: str | None = None,
    principal_type: str = "AWS",
    condition_mode: ConditionMode = ConditionMode.REQUEST,
    implicit_resource: bool = False,
) -> Decision:
    """Evaluate supplied identity or resource policies with explicit Deny precedence.

    With no ``principal``, Principal selectors are ignored, preserving the
    identity-policy behavior used by existing IAM checks. Supplying a principal
    enables Principal/NotPrincipal matching; statements without a selector are
    unknown in that mode. POSTURE condition mode reports satisfiable conditions
    as gates instead of treating absent request context as a failed condition.
    """
    request_context = context or {}
    allowed = False
    unconditional_allow = False
    allow_gates: list[ConditionGate] = []
    unknown_allows: list[str] = []
    unknown_denies: list[str] = []
    for raw_policy in policies:
        try:
            policy = parse_policy(raw_policy)
        except PolicyError as exc:
            return unknown(f"malformed policy: {exc}")
        for statement in policy["Statement"]:
            effect = statement["Effect"]
            applies, uncertain, reason, gates = _statement_applies(
                statement,
                action,
                resource,
                request_context,
                principal,
                principal_type,
                condition_mode,
                implicit_resource,
                effect,
            )
            if uncertain:
                effects = unknown_denies if effect == "Deny" else unknown_allows
                effects.append(f"{effect} statement could apply: {reason or 'unknown condition'}")
            elif applies and effect == "Deny":
                if gates:
                    # In POSTURE an unfixed TLS key admits a TLS request, which
                    # avoids exactly this plaintext-only Deny. Never generalize
                    # to IfExists or conditions with additional keys.
                    if not (
                        condition_mode is ConditionMode.POSTURE
                        and statement.get("Condition") == {"Bool": {"aws:SecureTransport": "false"}}
                    ):
                        unknown_denies.append(
                            "Deny statement could apply under condition gates: "
                            + ", ".join(key for _, key, _ in gates)
                        )
                else:
                    return DENY
            elif applies and effect == "Allow":
                allowed = True
                if gates:
                    allow_gates.extend(gates)
                else:
                    unconditional_allow = True
    if unknown_denies and allowed:
        return unknown("; ".join(unknown_denies))
    if unknown_allows and not unconditional_allow:
        return unknown("; ".join(unknown_allows + unknown_denies))
    if allowed:
        if allow_gates and not unconditional_allow:
            return Decision(DecisionStatus.ALLOW, gated_by=tuple(dict.fromkeys(allow_gates)))
        return ALLOW
    return NOT_ALLOWED


def effective_actions_allowed(
    policies: Iterable[dict[str, Any] | str],
    candidate_actions: Iterable[str],
    context: Mapping[str, Any] | None = None,
) -> dict[str, Decision]:
    """Return each candidate action's decision over the supplied policies."""
    documents = tuple(policies)
    return {
        action: evaluate(documents, action, resource="*", context=context)
        for action in candidate_actions
    }
