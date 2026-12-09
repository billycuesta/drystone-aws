"""Synthetic resource-policy cases through the production parser and evaluator."""

import json
from urllib.parse import quote

import pytest

from drystone.facts.iam.conditions import ConditionMode
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.ecr_policy import (
    IdentityRestriction,
    classify_identity_restriction,
    parse_ecr_policy,
    parse_resource_policy,
)
from drystone.facts.iam.evaluate import evaluate
from drystone.facts.iam.secretsmanager_policy import ACTION_PROBES, public_access

ACCOUNT = "123456789012"
ORG = "o-example123"
OTHER_ORG = "o-other123"
SECRET = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:synthetic-AbCdEf"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/Synthetic"


def statement(action="secretsmanager:GetSecretValue", principal="*", **extra):
    return {
        "Effect": "Allow",
        "Action": action,
        "Resource": "*",
        "Principal": principal,
        **extra,
    }


def decision(item, action="secretsmanager:GetSecretValue", principal="*", **kwargs):
    return evaluate(
        (parse_resource_policy({"Statement": item}),),
        action,
        SECRET,
        principal=principal,
        condition_mode=ConditionMode.POSTURE,
        **kwargs,
    )


@pytest.mark.parametrize("field", ["Principal", "NotPrincipal"])
@pytest.mark.parametrize("encoded", [False, True])
def test_parser_merges_case_variants_without_losing_principals(field, encoded):
    raw = statement()
    raw.pop("Principal")
    raw[field] = {"aws": ROLE, "AWS": ["*"], "sErViCe": "lambda.amazonaws.com"}
    document = {"Statement": raw}
    source = quote(json.dumps(document)) if encoded else document
    parsed = parse_resource_policy(source)["Statement"][0]
    assert parsed[field] == {"AWS": [ROLE, "*"], "Service": ["lambda.amazonaws.com"]}
    assert parse_ecr_policy(source) == parse_resource_policy(source)
    assert raw[field]["aws"] == ROLE, "parsing must not mutate caller evidence"


@pytest.mark.parametrize(
    ("operator", "value", "wildcard", "expected"),
    [
        ("StringEquals", ORG, True, IdentityRestriction.VERIFIED),
        ("StringLike", ORG, True, IdentityRestriction.VERIFIED),
        ("StringEquals", OTHER_ORG, True, IdentityRestriction.UNRESTRICTED),
        ("StringEquals", [ORG, OTHER_ORG], True, IdentityRestriction.UNRESTRICTED),
        ("StringLike", "o-*", True, IdentityRestriction.UNVERIFIED),
        ("StringNotEquals", ORG, True, IdentityRestriction.UNRESTRICTED),
        ("StringEqualsIfExists", ORG, True, IdentityRestriction.UNRESTRICTED),
        ("ForAllValues:StringEquals", ORG, True, IdentityRestriction.UNRESTRICTED),
        ("StringEquals", ORG, False, IdentityRestriction.UNVERIFIED),
        ("StringEquals", OTHER_ORG, False, IdentityRestriction.UNRESTRICTED),
    ],
)
def test_org_gate_classification_on_real_posture_decision(operator, value, wildcard, expected):
    principal = "*" if wildcard else ROLE
    result = decision(
        statement(principal=principal, Condition={operator: {"aws:PrincipalOrgID": value}}),
        principal=principal,
    )
    assert result.status is DecisionStatus.ALLOW
    assert (
        classify_identity_restriction(result, wildcard_principal=wildcard, own_org_id=ORG)
        is expected
    )


def test_unknown_org_and_nonidentity_gates_are_not_verified():
    result = decision(statement(Condition={"StringEquals": {"aws:PrincipalOrgID": ORG}}))
    assert (
        classify_identity_restriction(result, wildcard_principal=True, own_org_id=None)
        is IdentityRestriction.ORG_UNKNOWN
    )
    path = decision(statement(Condition={"StringEquals": {"aws:SourceVpce": "vpce-synthetic"}}))
    assert (
        classify_identity_restriction(path, wildcard_principal=True, own_org_id=ORG)
        is IdentityRestriction.UNVERIFIED
    )
    inert = decision(statement(Condition={"StringEquals": {"sts:ExternalId": "synthetic"}}))
    assert (
        classify_identity_restriction(
            inert, wildcard_principal=True, own_org_id=ORG, external_id_is_inert=True
        )
        is IdentityRestriction.UNRESTRICTED
    )


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("secretsmanager:GetSecretValue", "FAIL"),
        ("secretsmanager:BatchGetSecretValue", "FAIL"),
        ("secretsmanager:PutResourcePolicy", "FAIL"),
        ("secretsmanager:ReplicateSecretToRegions", "FAIL"),
    ],
)
def test_explicit_real_secret_actions_are_probed(action, expected):
    assert public_access({"Statement": statement(action)}, SECRET, ORG)[0] == expected


def test_static_probes_include_value_read_and_policy_mutation_actions():
    assert {
        "secretsmanager:GetSecretValue",
        "secretsmanager:BatchGetSecretValue",
        "secretsmanager:PutResourcePolicy",
        "secretsmanager:DeleteResourcePolicy",
    } <= set(ACTION_PROBES)


@pytest.mark.parametrize(
    ("pattern", "action"),
    [
        ("*", "secretsmanager:GetSecretValue"),
        ("secretsmanager:*", "secretsmanager:GetSecretValue"),
        ("secretsmanager:Get*", "secretsmanager:GetSecretValue"),
        ("secretsmanager:BatchGet*", "secretsmanager:BatchGetSecretValue"),
    ],
)
def test_action_wildcards_cover_real_secret_value_read(pattern, action):
    assert decision(statement(pattern), action=action).status is DecisionStatus.ALLOW
    assert public_access({"Statement": statement(pattern)}, SECRET, ORG)[0] == "FAIL"


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"NotAction": "secretsmanager:DescribeSecret"}, DecisionStatus.ALLOW),
        (
            {"NotResource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:other"},
            DecisionStatus.ALLOW,
        ),
        ({"NotPrincipal": {"AWS": ROLE}}, DecisionStatus.ALLOW),
    ],
)
def test_exclusion_selectors_are_evaluated_against_concrete_request(changes, expected):
    item = statement()
    for field in changes:
        item.pop(
            {"NotAction": "Action", "NotResource": "Resource", "NotPrincipal": "Principal"}[field]
        )
    item.update(changes)
    assert decision(item).status is expected


def test_explicit_deny_precedes_wildcard_allow_but_not_unrelated_action():
    allow = statement("secretsmanager:*")
    deny = dict(statement("secretsmanager:GetSecretValue"), Effect="Deny")
    assert decision([allow, deny]).status is DecisionStatus.DENY
    assert (
        decision([deny, allow], action="secretsmanager:PutSecretValue").status
        is DecisionStatus.ALLOW
    )


def test_kms_and_secrets_resource_evaluator_agree_on_principal_and_deny_semantics():
    for action in ("kms:Decrypt", "secretsmanager:GetSecretValue"):
        item = statement(action, principal={"aWs": ROLE})
        parsed = parse_resource_policy({"Statement": item})
        assert (
            evaluate(
                (parsed,), action, SECRET, principal=ROLE, condition_mode=ConditionMode.POSTURE
            ).status
            is DecisionStatus.ALLOW
        )
        assert (
            evaluate(
                (parsed,), action, SECRET, principal="*", condition_mode=ConditionMode.POSTURE
            ).status
            is DecisionStatus.NOT_ALLOWED
        )
        deny = dict(item, Effect="Deny")
        assert (
            evaluate(
                (parse_resource_policy({"Statement": [item, deny]}),),
                action,
                SECRET,
                principal=ROLE,
                condition_mode=ConditionMode.POSTURE,
            ).status
            is DecisionStatus.DENY
        )
