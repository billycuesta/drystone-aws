"""Secrets Manager action probes and resource-policy classification using the shared evaluator."""

import re
from collections.abc import Mapping
from typing import Any

from drystone.facts.iam.conditions import ConditionMode
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.ecr_policy import (
    IdentityRestriction,
    classify_identity_restriction,
    parse_resource_policy,
)
from drystone.facts.iam.evaluate import evaluate

# Secrets Manager actions that can read values or metadata, mutate a secret or its policy,
# or match global-action wildcard prefixes (such as GetRandomPassword). Wildcard statements
# (``*``, ``secretsmanager:*``, ``Batch*``, ``Get*``)
# are matched against this full set, so each action must be listed; explicit non-wildcard
# actions found in a policy are added in ``_actions`` to avoid missing newly released APIs.
_ACTION_NAMES = (
    "GetSecretValue",
    "GetRandomPassword",
    "BatchGetSecretValue",
    "DescribeSecret",
    "GetResourcePolicy",
    "ListSecretVersionIds",
    "ListSecrets",
    "PutSecretValue",
    "CreateSecret",
    "UpdateSecret",
    "DeleteSecret",
    "RestoreSecret",
    "RotateSecret",
    "CancelRotateSecret",
    "UpdateSecretVersionStage",
    "PutResourcePolicy",
    "DeleteResourcePolicy",
    "ValidateResourcePolicy",
    "TagResource",
    "UntagResource",
    "ReplicateSecretToRegions",
    "RemoveRegionsFromReplication",
    "StopReplicationToReplica",
)
ACTION_PROBES = tuple(f"secretsmanager:{name}" for name in _ACTION_NAMES)
_ACCOUNT_ARN = re.compile(r"^arn:(?:aws|aws-cn|aws-us-gov):(?:iam|sts):[^:]*:(\d{12}):.+$")


def _account(principal: str) -> str | None:
    if len(principal) == 12 and principal.isdigit():
        return principal
    match = _ACCOUNT_ARN.fullmatch(principal)
    return match.group(1) if match else None


def _actions(policy: Mapping[str, Any]) -> tuple[str, ...]:
    actions = set(ACTION_PROBES)
    for statement in policy["Statement"]:
        for action in statement.get("Action", ()):
            if action.split(":", 1)[0].casefold() == "secretsmanager" and not any(
                marker in action for marker in "*?"
            ):
                actions.add(action)
    return tuple(sorted(actions))


def public_access(document: Mapping, arn: str, own_org_id: str | None) -> tuple[str, str]:
    policy = parse_resource_policy(document)
    ambiguous = []
    restricted = []
    for action in _actions(policy):
        decision = evaluate(
            (policy,), action, arn, principal="*", condition_mode=ConditionMode.POSTURE
        )
        if decision.status is DecisionStatus.ALLOW:
            restriction = classify_identity_restriction(
                decision,
                wildcard_principal=True,
                own_org_id=own_org_id,
                external_id_is_inert=True,
            )
            if restriction is IdentityRestriction.UNRESTRICTED:
                return "FAIL", f"Resource policy allows public access to {action}."
            if restriction is IdentityRestriction.VERIFIED:
                restricted.append(action)
            else:
                ambiguous.append(f"{action}: organization unknown or conditional grant")
        elif decision.status is DecisionStatus.UNKNOWN:
            ambiguous.append(f"{action}: {decision.reason}")
    if ambiguous:
        return "MANUAL", "Public access requires manual review: " + "; ".join(ambiguous)
    if restricted:
        return "PASS", "Wildcard grants are bounded by the account's own organization."
    return "PASS", "No effective public access was found."


def cross_account_access(
    document: Mapping, arn: str, account_id: str, own_org_id: str | None
) -> tuple[str, str]:
    policy = parse_resource_policy(document)
    statements = []
    principals: set[str] = set()
    uncertain = False
    for statement in policy["Statement"]:
        if statement["Effect"] != "Allow":
            statements.append(statement)
            continue
        selector = statement.get("Principal")
        if not isinstance(selector, Mapping) or "NotPrincipal" in statement:
            uncertain = True
            continue
        aws = selector.get("AWS", ())
        named = [value for value in aws if value != "*" and not any(c in value for c in "*?")]
        if any(value != "*" and any(c in value for c in "*?") for value in aws):
            uncertain = True
        if any(kind != "AWS" for kind in selector):
            uncertain = True
        if named:
            narrowed = dict(statement)
            narrowed["Principal"] = {"AWS": named}
            statements.append(narrowed)
            principals.update(named)
    foreign = sorted(value for value in principals if _account(value) not in (None, account_id))
    if any(_account(value) is None for value in principals):
        uncertain = True
    if not foreign:
        if uncertain:
            return "MANUAL", "Principal selectors require manual cross-account review."
        return "PASS", "No named external account grant was found."
    scoped = {"Statement": statements}
    ambiguous = []
    for principal in foreign:
        for action in _actions(policy):
            decision = evaluate(
                (scoped,), action, arn, principal=principal, condition_mode=ConditionMode.POSTURE
            )
            if decision.status is DecisionStatus.ALLOW:
                restriction = classify_identity_restriction(
                    decision,
                    wildcard_principal=False,
                    own_org_id=own_org_id,
                    external_id_is_inert=True,
                )
                if restriction is IdentityRestriction.UNRESTRICTED:
                    return (
                        "FAIL",
                        f"Resource policy grants cross-account access to {principal} ({action}).",
                    )
                else:
                    ambiguous.append(f"{principal}: conditional grant requires review")
            elif decision.status is DecisionStatus.UNKNOWN:
                ambiguous.append(f"{principal}: {decision.reason}")
    if ambiguous or uncertain:
        return "MANUAL", "Cross-account access requires manual review: " + "; ".join(ambiguous)
    return "PASS", "No effective named cross-account grant was found."
