"""Project resource policies to named AWS account routes, not effective access."""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.public_storage_archive import is_account
from drystone.facts.iam.iam_glob import iam_glob_match

_SECRET_ACTIONS = tuple(
    "secretsmanager:" + action
    for action in """GetSecretValue DescribeSecret PutSecretValue UpdateSecret DeleteSecret
    RotateSecret GetResourcePolicy PutResourcePolicy DeleteResourcePolicy ListSecretVersionIds
    TagResource UntagResource UpdateSecretVersionStage RestoreSecret ReplicateSecretToRegions
    RemoveRegionsFromReplication""".split()
)
_NAMESPACES = {
    "secret": "secretsmanager",
    "dynamodb_table": "dynamodb",
    "s3_bucket": "s3",
    "access_point": "s3",
}


@dataclass(frozen=True)
class NamedAccount:
    account: str
    principal: str
    propose: bool
    proposal_withheld_deny: bool


def _get(row, field):
    return row.get(field) if isinstance(row, Mapping) else None


def _items(value):
    return (
        tuple(value)
        if isinstance(value, (list, tuple))
        else (value,)
        if isinstance(value, str)
        else ()
    )


def principal_account(principal, partition):
    if is_account(principal):
        return principal
    if not isinstance(principal, str):
        return None
    pattern = (
        rf"arn:{re.escape(partition)}:(?:iam::([0-9]{{12}}):(?:root|(?:user|role)/[\w+=,.@/-]{{1,512}})"
        r"|sts::([0-9]{12}):(?:assumed-role/[\w+=,.@-]{1,64}/|federated-user/)[\w+=,.@-]{1,64})"
    )
    match = re.fullmatch(pattern, principal, re.ASCII)
    return next((value for value in match.groups() if value), None) if match else None


def _applies(target, arn, kind):
    if len(target) > 2048:
        return False
    suffix = {"s3_bucket": "/", "access_point": "/object/", "dynamodb_table": "/index/"}.get(kind)
    return iam_glob_match(target, arn) or bool(
        suffix and suffix in target and iam_glob_match(target.split(suffix, 1)[0], arn)
    )


def _action(value):
    return isinstance(value, str) and re.fullmatch(r"\*|[A-Za-z0-9-]+:[A-Za-z0-9*?]{1,80}", value)


def named_policy_accounts(document, kind, arn, partition, local):
    """Return only named AWS principals, proposal signals, and a coverage flag."""
    statements = _get(document, "Statement")
    if isinstance(statements, Mapping):
        statements = (statements,)
    if not isinstance(statements, (list, tuple)) or not statements:
        return (), True
    namespace = _NAMESPACES[kind]
    # A potential Deny suppresses proposals, not allow declarations. No IAM evaluation.
    deny = any(_get(stmt, "Effect") == "Deny" for stmt in statements)
    named, gap = {}, False
    for stmt in statements:
        effect = _get(stmt, "Effect")
        if effect == "Deny":
            continue
        if effect != "Allow" or any(
            f"Not{key}" in stmt for key in ("Action", "Resource", "Principal")
        ):
            gap = True
            continue
        targets, actions = _items(stmt.get("Resource")), _items(stmt.get("Action"))
        if (
            not targets
            or not all(isinstance(s, str) and s for s in targets)
            or not actions
            or not all(map(_action, actions))
        ):
            gap = True
            continue
        if not any(_applies(target, arn, kind) for target in targets):
            continue
        secret_read = False
        if kind == "secret":
            matching = {
                action
                for action in _SECRET_ACTIONS
                if any(iam_glob_match(pattern.lower(), action.lower()) for pattern in actions)
            }
            if not matching:
                gap = True
                continue
            secret_read = "secretsmanager:GetSecretValue" in matching
        elif not any(
            action == "*" or action.lower().startswith(namespace + ":") for action in actions
        ):
            continue
        conditional = "Condition" in stmt and stmt["Condition"] != {}
        gap |= conditional
        principal = stmt.get("Principal")
        if principal == "*":
            continue
        if not isinstance(principal, Mapping) or not principal:
            gap = True
            continue
        members = _items(principal.get("AWS"))
        gap |= ("AWS" in principal and not members) or bool(set(principal) - {"AWS", "Service"})
        for member in members:
            if member == "*":
                continue
            account = principal_account(member, partition)
            if account is None:
                gap = True
            elif account != local:
                key = account, member
                named[key] = (secret_read and not conditional) or named.get(key, False)
    return tuple(
        NamedAccount(account, member, candidate and not deny, candidate and deny)
        for (account, member), candidate in named.items()
    ), gap
