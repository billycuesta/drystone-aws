"""Bounded, reproducible invariants of the production resource-policy evaluator."""

from hypothesis import given, settings
from hypothesis import strategies as st

from drystone.facts.iam.conditions import ConditionMode
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.ecr_policy import (
    IdentityRestriction,
    classify_identity_restriction,
    parse_resource_policy,
)
from drystone.facts.iam.evaluate import evaluate
from drystone.facts.iam.secretsmanager_policy import public_access

ACCOUNT = "123456789012"
ORG = "o-example123"
SECRET = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:synthetic-AbCdEf"
SMALL = settings(max_examples=30, deadline=None, derandomize=True)
ACTIONS = st.sampled_from(
    [
        "secretsmanager:GetSecretValue",
        "secretsmanager:PutSecretValue",
        "secretsmanager:DeleteResourcePolicy",
    ]
)


def statement(action, principal="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": "*", "Principal": principal, **extra}


def outcome(items, action, principal="*"):
    return evaluate(
        (parse_resource_policy({"Statement": items}),),
        action,
        SECRET,
        principal=principal,
        condition_mode=ConditionMode.POSTURE,
    )


@SMALL
@given(ACTIONS, st.sampled_from(["*", "secretsmanager:*", "secretsmanager:Get*"]))
def test_matching_action_case_and_statement_order(action, pattern):
    item = statement(action)
    other = statement(pattern)
    first = outcome([item, other], action)
    assert first.status is DecisionStatus.ALLOW
    assert outcome([other, item], action).status is first.status
    assert outcome([item, other, item], action).status is first.status
    assert outcome([dict(item, Action=action.swapcase()), other], action).status is first.status


@SMALL
@given(ACTIONS, st.sampled_from(["*", {"AWS": "*"}, {"aws": ["*"]}]))
def test_unconditional_wildcard_grant_and_exact_deny(action, principal):
    allow = statement(action, principal)
    deny = dict(allow, Effect="Deny")
    assert outcome(allow, action).status is DecisionStatus.ALLOW
    assert outcome([allow, deny], action).status is DecisionStatus.DENY
    assert outcome([deny, allow], action).status is DecisionStatus.DENY
    assert public_access({"Statement": allow}, SECRET, ORG)[0] == "FAIL"
    assert public_access({"Statement": [allow, deny]}, SECRET, ORG)[0] == "PASS"


@SMALL
@given(
    ACTIONS,
    st.sampled_from(["StringEquals", "StringLike"]),
    st.sampled_from([ORG, "o-foreign123", "o-*"]),
)
def test_organization_gate_classification_is_action_independent(action, operator, value):
    item = statement(action, Condition={operator: {"aws:PrincipalOrgID": value}})
    result = outcome(item, action)
    assert result.status is DecisionStatus.ALLOW
    expected = (
        IdentityRestriction.UNVERIFIED
        if "*" in value
        else IdentityRestriction.VERIFIED
        if value == ORG
        else IdentityRestriction.UNRESTRICTED
    )
    assert (
        classify_identity_restriction(result, wildcard_principal=True, own_org_id=ORG) is expected
    )


@SMALL
@given(ACTIONS, st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=12))
def test_named_principal_does_not_become_public(action, role):
    named = f"arn:aws:iam::{ACCOUNT}:role/{role}"
    item = statement(action, {"aWs": named})
    assert outcome(item, action, principal=named).status is DecisionStatus.ALLOW
    assert outcome(item, action).status is DecisionStatus.NOT_ALLOWED
    assert public_access({"Statement": item}, SECRET, ORG)[0] == "PASS"
