"""Shared IAM broad-permission detectors for static policy checks."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.conditions import ConditionMode, evaluate_condition, has_condition
from drystone.facts.iam.decision import ConditionGate, DecisionStatus
from drystone.facts.iam.iam_glob import (
    iam_glob_can_accept_after,
    iam_glob_has_bare_trailing_star_after,
)
from drystone.facts.iam.policy import PolicyError, exclusion_deny_note, parse_policy
from drystone.facts.iam.policy_documents import default_document

AUTH_KEY = "iam/authorization_details"
AWS_MANAGED_MARKER = ":iam::aws:policy/"
DELETE_ACTIONS = (
    "iam:DeleteAccessKey",
    "iam:DeleteAccountAlias",
    "iam:DeleteAccountPasswordPolicy",
    "iam:DeleteGroup",
    "iam:DeleteGroupPolicy",
    "iam:DeleteInstanceProfile",
    "iam:DeleteLoginProfile",
    "iam:DeleteOpenIDConnectProvider",
    "iam:DeletePolicy",
    "iam:DeletePolicyVersion",
    "iam:DeleteRole",
    "iam:DeleteRolePermissionsBoundary",
    "iam:DeleteRolePolicy",
    "iam:DeleteSAMLProvider",
    "iam:DeleteSSHPublicKey",
    "iam:DeleteServerCertificate",
    "iam:DeleteServiceLinkedRole",
    "iam:DeleteServiceSpecificCredential",
    "iam:DeleteSigningCertificate",
    "iam:DeleteUser",
    "iam:DeleteUserPermissionsBoundary",
    "iam:DeleteUserPolicy",
    "iam:DeleteVirtualMFADevice",
)


@dataclass(frozen=True, slots=True)
class PolicyTarget:
    """A managed or inline policy document to evaluate as one result resource."""

    resource_id: str
    resource_arn: str | None
    document: Any


@dataclass(frozen=True, slots=True)
class BroadPermissionReport:
    """Static posture result for broad action grants in one policy."""

    allowed: frozenset[str] = frozenset()
    unknown: tuple[str, ...] = ()
    gated_by: tuple[ConditionGate, ...] = field(default_factory=tuple)


def customer_managed_policy_targets(data: Mapping[str, Any]) -> Iterable[PolicyTarget]:
    """Yield customer-managed policies from GetAccountAuthorizationDetails."""
    policies = data.get("Policies")
    if not isinstance(policies, (list, tuple)):
        raise TypeError("iam/authorization_details must contain Policies")
    for index, policy in enumerate(policies):
        # Position-qualified identity: two unreadable entries sharing one id make
        # the runner reject the duplicate and the whole check collapses.
        if not isinstance(policy, Mapping):
            yield PolicyTarget(f"unidentified-policy-{index}", None, None)
            continue
        arn = policy.get("Arn")
        if not isinstance(arn, str):
            # A policy the account really has, reported under a position-qualified id,
            # is still a policy. Skipping it made the check look clean for an entry it
            # never looked at, so the evaluator gets it as MANUAL instead.
            name = policy.get("PolicyName")
            label = f"unidentified-policy-{index}"
            if isinstance(name, str) and name:
                label = f"{name}-{label}"
            yield PolicyTarget(label, None, PolicyError("policy has no usable Arn"))
            continue
        if AWS_MANAGED_MARKER in arn:
            continue
        name = str(
            policy.get("PolicyName") or arn.rsplit("/", 1)[-1] or f"unidentified-policy-{index}"
        )
        try:
            document = default_document(policy)
        except Exception as exc:  # noqa: BLE001 - converted to MANUAL by evaluator.
            document = PolicyError(str(exc))
        yield PolicyTarget(name, arn, document)


def inline_policy_targets(data: Mapping[str, Any]) -> Iterable[PolicyTarget]:
    """Yield user, group, and non-service-linked-role inline policies."""
    for section, name_key, policy_key, kind in (
        ("UserDetailList", "UserName", "UserPolicyList", "user"),
        ("GroupDetailList", "GroupName", "GroupPolicyList", "group"),
        ("RoleDetailList", "RoleName", "RolePolicyList", "role"),
    ):
        items = data.get(section)
        if not isinstance(items, (list, tuple)):
            raise TypeError(f"iam/authorization_details must contain {section}")
        for position, item in enumerate(items):
            if (
                not isinstance(item, Mapping)
                or not isinstance(item.get(name_key), str)
                or not item.get(name_key)
            ):
                yield PolicyTarget(
                    f"{kind}/unidentified-{position}/unidentified-policy-0", None, None
                )
                continue
            if kind == "role" and str(item.get("Path", "")).startswith("/aws-service-role/"):
                continue
            entity_arn = item.get("Arn") if isinstance(item.get("Arn"), str) else None
            policies = item.get(policy_key, ())
            if not isinstance(policies, (list, tuple)):
                yield PolicyTarget(
                    f"{kind}/{item[name_key]}/unidentified-policy-0",
                    entity_arn,
                    None,
                )
                continue
            for policy_position, policy in enumerate(policies):
                if not isinstance(policy, Mapping):
                    yield PolicyTarget(
                        f"{kind}/{item[name_key]}/unidentified-policy-{policy_position}",
                        entity_arn,
                        None,
                    )
                    continue
                policy_name = str(
                    policy.get("PolicyName") or f"unidentified-policy-{policy_position}"
                )
                yield PolicyTarget(
                    f"{kind}/{item[name_key]}/{policy_name}",
                    entity_arn,
                    policy.get("PolicyDocument"),
                )


def all_identity_policy_targets(data: Mapping[str, Any]) -> tuple[PolicyTarget, ...]:
    """Return customer-managed and inline policy targets in deterministic order."""
    return tuple(customer_managed_policy_targets(data)) + tuple(inline_policy_targets(data))


def _validated_policy(document: Any) -> tuple[dict[str, Any] | None, tuple[str, ...]]:
    if document is None:
        return None, ("policy document is missing",)
    if isinstance(document, Exception):
        return None, (str(document),)
    try:
        return parse_policy(document), ()
    except PolicyError as exc:
        return None, (f"malformed policy: {exc}",)


def _resource_types_for_action(action: str) -> tuple[str, ...]:
    action_name = action.split(":", 1)[1] if ":" in action else action
    if "SAMLProvider" in action_name:
        return ("saml-provider",)
    if "OpenIDConnectProvider" in action_name:
        return ("oidc-provider",)
    if "VirtualMFADevice" in action_name:
        return ("mfa",)
    if "MFADevice" in action_name:
        return ("user",)
    if "ServiceSpecificCredential" in action_name:
        return ("user",)
    if "Role" in action_name:
        return ("role",)
    if "Policy" in action_name:
        return ("policy", "user", "group", "role")
    if "Group" in action_name:
        return ("group",)
    if "User" in action_name or "LoginProfile" in action_name or "AccessKey" in action_name:
        return ("user",)
    if "InstanceProfile" in action_name:
        return ("instance-profile",)
    if "ServerCertificate" in action_name:
        return ("server-certificate",)
    return (
        "user",
        "mfa",
        "role",
        "policy",
        "saml-provider",
        "oidc-provider",
        "group",
        "instance-profile",
        "server-certificate",
    )


def _fresh_char(pattern: str) -> str:
    for codepoint in range(1, 0xD800):
        candidate = chr(codepoint)
        if candidate not in pattern:
            return candidate
    raise ValueError("could not find a fresh character for IAM glob analysis")


def _resource_roots(
    pattern: str,
    actions: Iterable[str],
    *,
    account_id: str | None,
    partition: str,
    include_universal_types: bool = True,
) -> tuple[str, ...]:
    account = account_id or _fresh_char(pattern) * 12
    action_types = {
        resource_type for action in actions for resource_type in _resource_types_for_action(action)
    }
    if include_universal_types:
        action_types |= {
            "user",
            "mfa",
            "role",
            "policy",
            "saml-provider",
            "oidc-provider",
            "group",
            "instance-profile",
            "server-certificate",
        }
    resource_types = sorted(action_types)
    return tuple(
        f"arn:{partition}:iam::{account}:{resource_type}/" for resource_type in resource_types
    )


def _resource_pattern_is_broad(
    pattern: str,
    actions: Iterable[str],
    *,
    account_id: str | None,
    partition: str,
) -> bool:
    fresh = _fresh_char(pattern)
    return any(
        iam_glob_can_accept_after(pattern, root + fresh)
        for root in _resource_roots(pattern, actions, account_id=account_id, partition=partition)
    )


def _notresource_excludes_all_names(
    pattern: str,
    actions: Iterable[str],
    *,
    account_id: str | None,
    partition: str,
) -> bool:
    return any(
        iam_glob_has_bare_trailing_star_after(pattern, root)
        for root in _resource_roots(pattern, actions, account_id=account_id, partition=partition)
    )


def _notresource_scope_is_broad(
    patterns: Sequence[str],
    actions: Iterable[str],
    *,
    account_id: str | None,
    partition: str,
) -> bool:
    if not patterns:
        return True
    roots = {
        root
        for pattern in patterns
        for root in _resource_roots(
            pattern,
            actions,
            account_id=account_id,
            partition=partition,
            include_universal_types=False,
        )
    }
    return any(
        not any(iam_glob_has_bare_trailing_star_after(pattern, root) for pattern in patterns)
        for root in roots
    )


def _statement_resource_scope(
    statement: Mapping[str, Any],
    account_id: str | None,
    partition: str,
    actions: Iterable[str],
) -> bool | None:
    if "NotResource" in statement:
        return _notresource_scope_is_broad(
            statement["NotResource"], actions, account_id=account_id, partition=partition
        )
    resources = statement.get("Resource")
    if resources is None:
        return None
    return any(
        _resource_pattern_is_broad(resource, actions, account_id=account_id, partition=partition)
        for resource in resources
    )


def _statement_action_set(statement: Mapping[str, Any], actions: Iterable[str]) -> set[str]:
    candidates = tuple(actions)
    if "Action" in statement:
        return {
            action
            for action in candidates
            if any(action_matches(pattern, action) for pattern in statement["Action"])
        }
    return {
        action
        for action in candidates
        if not any(action_matches(pattern, action) for pattern in statement["NotAction"])
    }


def _unconditional_wildcard_deny_actions(
    policy: Mapping[str, Any], actions: Iterable[str]
) -> set[str]:
    denied: set[str] = set()
    for statement in policy["Statement"]:
        if statement["Effect"] != "Deny" or statement.get("Resource") is None:
            continue
        if "*" not in statement["Resource"]:
            continue
        if has_condition(statement):
            # An empty Condition block is no condition for AWS, so the Deny below
            # still cancels unconditionally.
            continue
        if exclusion_deny_note(statement) is not None:
            # REV-IAM-6: a Deny built from NotAction or NotResource is reported,
            # never applied - what it spares can include the right to delete it.
            continue
        denied.update(_statement_action_set(statement, actions))
    return denied


def _exclusion_deny_notes(policy: Mapping[str, Any]) -> tuple[str, ...]:
    """Exclusion-list Denys worth annotating on a finding."""
    return tuple(
        note
        for note in (exclusion_deny_note(statement) for statement in policy["Statement"])
        if note is not None
    )


def broad_action_report(
    document: Any,
    actions: Iterable[str],
    *,
    partition: str,
    account_id: str | None = None,
) -> BroadPermissionReport:
    """Evaluate whether a document broadly allows any candidate action.

    ``partition`` is required and must come from the snapshot manifest: broad
    resource roots are ARN prefixes, so judging an ``aws-us-gov`` or ``aws-cn``
    account with ``aws`` roots would miss a grant that is broad in its own
    partition.

    This is a posture analysis, not a concrete request simulation: broad resource
    patterns and restricting Conditions remain findings, while unknown Conditions
    become MANUAL inputs for the caller.
    """
    policy, validation_errors = _validated_policy(document)
    if policy is None:
        return BroadPermissionReport(unknown=validation_errors)

    candidates = tuple(actions)
    denied = _unconditional_wildcard_deny_actions(policy, candidates)
    allowed: set[str] = set()
    unknowns: list[str] = []
    gates: list[ConditionGate] = []
    for statement in policy["Statement"]:
        if statement["Effect"] != "Allow":
            continue
        statement_actions = _statement_action_set(statement, candidates) - denied
        if not statement_actions:
            continue
        broad_scope = _statement_resource_scope(statement, account_id, partition, statement_actions)
        if broad_scope is None:
            unknowns.append("Allow statement has no Resource or NotResource")
            continue
        if not broad_scope:
            continue
        condition = evaluate_condition(statement.get("Condition"), {}, mode=ConditionMode.POSTURE)
        if condition.status is DecisionStatus.NOT_ALLOWED:
            continue
        if condition.status is DecisionStatus.UNKNOWN:
            unknowns.append(condition.reason or "unknown Allow Condition")
            continue
        allowed.update(statement_actions)
        gates.extend(condition.gated_by)
    gates.extend(("Deny", "exclusion", note) for note in _exclusion_deny_notes(policy))
    return BroadPermissionReport(
        allowed=frozenset(sorted(allowed)),
        unknown=tuple(unknowns),
        gated_by=tuple(dict.fromkeys(gates)),
    )


def broad_action_decisions(
    document: Any,
    actions: Iterable[str],
    *,
    partition: str,
    account_id: str | None = None,
) -> tuple[set[str], list[str], tuple[ConditionGate, ...]]:
    """Compatibility wrapper returning allowed actions, unknowns, and gates."""
    report = broad_action_report(document, actions, account_id=account_id, partition=partition)
    return set(report.allowed), list(report.unknown), report.gated_by


def wildcard_delete_report(
    document: Any, *, partition: str, account_id: str | None = None
) -> BroadPermissionReport:
    """Evaluate IAM-038: wildcard grants that expand to 2+ IAM Delete actions.

    ``partition`` must come from the snapshot manifest, as in
    ``broad_action_report``.
    """
    policy, validation_errors = _validated_policy(document)
    if policy is None:
        return BroadPermissionReport(unknown=validation_errors)

    denied = _unconditional_wildcard_deny_actions(policy, DELETE_ACTIONS)
    allowed: set[str] = set()
    unknowns: list[str] = []
    gates: list[ConditionGate] = []
    for statement in policy["Statement"]:
        if statement["Effect"] != "Allow":
            continue
        expanded = _statement_action_set(statement, DELETE_ACTIONS)
        if len(expanded) < 2:
            continue
        expanded -= denied
        if len(expanded) < 2:
            continue
        broad_scope = _statement_resource_scope(statement, account_id, partition, expanded)
        if broad_scope is None:
            unknowns.append("Allow statement has no Resource or NotResource")
            continue
        if not broad_scope:
            continue
        condition = evaluate_condition(statement.get("Condition"), {}, mode=ConditionMode.POSTURE)
        if condition.status is DecisionStatus.NOT_ALLOWED:
            continue
        if condition.status is DecisionStatus.UNKNOWN:
            unknowns.append(condition.reason or "unknown Allow Condition")
            continue
        allowed.update(expanded)
        gates.extend(condition.gated_by)
    gates.extend(("Deny", "exclusion", note) for note in _exclusion_deny_notes(policy))
    return BroadPermissionReport(
        allowed=frozenset(sorted(allowed)),
        unknown=tuple(unknowns),
        gated_by=tuple(dict.fromkeys(gates)),
    )
