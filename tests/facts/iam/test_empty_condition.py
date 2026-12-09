"""PI-1: an empty ``Condition`` block is no condition at all.

AWS evaluates a statement whose Condition is an empty object exactly like one
with no Condition key, so a ``Deny *`` on ``*`` written with ``"Condition": {}``
cancels a grant. Every lib that decides whether a Deny applies read the key as
"present or absent" instead, which turned an unconditional Deny into a
conditional one and cost a PASS: the principal really cannot do the thing.

These tests pin the shared helper and the parity at every decision point, in
both directions, so no lib can drift back to treating an empty block as a
restriction.
"""

from collections.abc import Mapping
from typing import Any

from drystone.facts.iam.admin import is_full_admin
from drystone.facts.iam.assume_graph import IdentityState, identity_assume_state
from drystone.facts.iam.broad_permissions import (
    broad_action_report,
    wildcard_delete_report,
)
from drystone.facts.iam.conditions import has_condition, is_mfa_only_condition
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.privesc import PRIVILEGE_ESCALATION_COMBINATIONS, find_privilege_escalation
from drystone.facts.iam.trust import is_publicly_assumable

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/Admin"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/alice"
DELETE_ACTIONS = ["iam:DeleteAccessKey", "iam:DeleteLoginProfile"]
ESCALATION_ACTIONS = sorted(PRIVILEGE_ESCALATION_COMBINATIONS["CreatePolicyVersion"])
EMPTY: dict[str, Any] = {}


def _statement(*statements: Mapping[str, Any], **fields: Any) -> dict[str, Any]:
    items = [dict(statement) for statement in statements]
    if fields:
        items.append(fields)
    return {"Version": "2012-10-17", "Statement": items}


def test_helper_reads_missing_absent_and_empty_condition_as_no_condition() -> None:
    assert has_condition({"Effect": "Deny"}) is False
    assert has_condition({"Effect": "Deny", "Condition": None}) is False
    assert has_condition({"Effect": "Deny", "Condition": {}}) is False
    assert has_condition({"Effect": "Deny", "Condition": {"Bool": {"x": "true"}}}) is True
    # Unreadable junk stays a condition: a Deny may not cancel on a block we cannot
    # evaluate, and an Allow must not be read as unconditional either.
    assert has_condition({"Effect": "Deny", "Condition": "nonsense"}) is True
    assert has_condition({"Effect": "Deny", "Condition": []}) is True


def test_helper_reports_only_real_mfa_conditions_as_mfa_only() -> None:
    assert is_mfa_only_condition(EMPTY) is False
    assert is_mfa_only_condition({"Bool": {"aws:MultiFactorAuthPresent": "true"}}) is True


def test_deny_with_empty_condition_cancels_full_admin_like_an_absent_one() -> None:
    documents = [
        _statement(Effect="Allow", Action="*", Resource="*"),
        _statement(Effect="Deny", Action="*", Resource="*", **{"Condition": {}}),
    ]
    assert is_full_admin(documents).status is DecisionStatus.DENY
    without = [
        _statement(Effect="Allow", Action="*", Resource="*"),
        _statement(Effect="Deny", Action="*", Resource="*"),
    ]
    assert is_full_admin(without).status is is_full_admin(documents).status


def test_deny_with_a_real_condition_still_does_not_cancel_admin() -> None:
    documents = [
        _statement(Effect="Allow", Action="*", Resource="*"),
        _statement(
            Effect="Deny",
            Action="*",
            Resource="*",
            **{"Condition": {"StringEquals": {"aws:username": "bob"}}},
        ),
    ]
    assert is_full_admin(documents).status is DecisionStatus.ALLOW


def test_allow_with_empty_condition_is_an_unconditional_allow() -> None:
    documents = [_statement(Effect="Allow", Action="*", Resource="*", **{"Condition": {}})]
    report = is_full_admin(documents)
    assert report.admin_without_mfa is True
    assert report.gated_by == ()


def test_wildcard_delete_deny_with_empty_condition_applies() -> None:
    allow = {"Effect": "Allow", "Action": DELETE_ACTIONS, "Resource": "*"}
    empty = {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {}}
    absent = {"Effect": "Deny", "Action": "*", "Resource": "*"}

    assert wildcard_delete_report(_statement(**allow), partition="aws").allowed
    for deny in (empty, absent):
        report = wildcard_delete_report(_statement(allow, deny), partition="aws")
        assert report.allowed == set(), deny
    narrowing = {
        "Effect": "Deny",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:username": "bob"}},
    }
    assert wildcard_delete_report(_statement(allow, narrowing), partition="aws").allowed


def test_broad_action_deny_with_empty_condition_applies() -> None:
    action = "iam:DeactivateMFADevice"
    allow = {"Effect": "Allow", "Action": action, "Resource": "*"}
    report = broad_action_report(
        _statement(
            allow,
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {},
            },
        ),
        (action,),
        partition="aws",
        account_id=ACCOUNT,
    )
    assert report.allowed == frozenset()
    assert report.unknown == ()


def test_privesc_deny_with_empty_condition_cancels_the_combination() -> None:
    allow = {"Effect": "Allow", "Action": ESCALATION_ACTIONS, "Resource": "*"}
    narrowed = {
        "Effect": "Deny",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:username": "bob"}},
    }
    for deny in (
        {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {}},
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
    ):
        report = find_privilege_escalation([_statement(**allow), _statement(**deny)])
        assert report.exploitable_without_mfa == (), deny
        assert report.only_with_mfa == (), deny
    kept = find_privilege_escalation([_statement(**allow), _statement(**narrowed)])
    assert kept.exploitable_without_mfa


def test_assume_grant_deny_with_empty_condition_cancels() -> None:
    def assume(effect: str, **extra: Any) -> dict[str, Any]:
        return {"Effect": effect, "Action": "sts:AssumeRole", "Resource": [ROLE_ARN], **extra}

    absent = identity_assume_state(
        [_statement(**assume("Allow")), _statement(**assume("Deny"))], ROLE_ARN
    )
    empty = identity_assume_state(
        [_statement(**assume("Allow")), _statement(**assume("Deny", Condition={}))], ROLE_ARN
    )
    assert absent.state is IdentityState.CANCELLED
    assert empty.state is IdentityState.CANCELLED


def test_public_trust_with_empty_condition_is_still_public() -> None:
    trust = _statement(
        Effect="Allow",
        Action="sts:AssumeRole",
        **{"Principal": {"AWS": "*"}, "Condition": {}},
    )
    assert is_publicly_assumable(trust) is True
