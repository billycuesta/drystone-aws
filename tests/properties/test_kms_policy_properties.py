"""Bounded synthetic invariants of the shared resource-policy evaluator for KMS actions."""

from hypothesis import given, settings
from hypothesis import strategies as st

from drystone.facts.iam.conditions import ConditionMode
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.ecr_policy import parse_resource_policy
from drystone.facts.iam.evaluate import evaluate

ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/Synthetic"
KEY = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/target"
SMALL = settings(max_examples=30, deadline=None)
ACTIONS = st.sampled_from(["kms:Encrypt", "kms:Decrypt", "kms:ReEncryptTo", "kms:DescribeKey"])
PRINCIPALS = st.sampled_from(["*", {"AWS": "*"}, {"AWS": [ROLE]}, {"Service": "s3.amazonaws.com"}])
RESOURCES = st.sampled_from(["*", KEY, f"arn:aws:kms:us-east-1:{ACCOUNT}:key/other"])


def statement(action, principal="*", **fields):
    return {"Effect": "Allow", "Action": action, "Principal": principal, "Resource": "*", **fields}


def decision(items, action, principal="*"):
    return evaluate(
        (parse_resource_policy({"Statement": items}),),
        action,
        KEY,
        principal=principal,
        condition_mode=ConditionMode.POSTURE,
    )


def status(items, action, principal="*"):
    return decision(items, action, principal).status


@st.composite
def statements(draw):
    return statement(draw(ACTIONS), draw(PRINCIPALS), Resource=draw(RESOURCES))


@SMALL
@given(st.lists(statements(), min_size=1, max_size=4), ACTIONS)
def test_decision_determinism_order_and_duplicate(items, action):
    expected = status(items, action)
    assert status(items, action) is expected
    assert status(list(reversed(items)), action) is expected
    assert status([*items, items[0]], action) is expected


@SMALL
@given(ACTIONS)
def test_exact_deny_overrides_matching_allow_regardless_of_order(action):
    allow = statement(action)
    deny = dict(allow, Effect="Deny")
    assert status(allow, action) is DecisionStatus.ALLOW
    assert status([allow, deny], action) is DecisionStatus.DENY
    assert status([deny, allow], action) is DecisionStatus.DENY
    other = "kms:Decrypt" if action != "kms:Decrypt" else "kms:Encrypt"
    assert status([allow, deny], other) is DecisionStatus.NOT_ALLOWED


@SMALL
@given(st.lists(statements(), min_size=1, max_size=3), statements(), ACTIONS)
def test_allow_and_covering_deny_monotonicity(items, added, action):
    base = status(items, action)
    if base is DecisionStatus.DENY:
        assert status([*items, added], action) is DecisionStatus.DENY
    risky = statement(action)
    denied = dict(risky, Effect="Deny")
    assert status(risky, action) is DecisionStatus.ALLOW
    assert status([risky, denied], action) is DecisionStatus.DENY
    if base is DecisionStatus.NOT_ALLOWED:
        assert status([*items, denied], action) is DecisionStatus.DENY


@SMALL
@given(ACTIONS, PRINCIPALS)
def test_action_case_and_principal_spelling(action, principal):
    raw = statement(action, principal)
    assert status(raw, action) is status(dict(raw, Action=action.swapcase()), action)
    assert status(statement(action, "*"), action) is DecisionStatus.ALLOW
    assert status(statement(action, {"AWS": ROLE}), action, principal=ROLE) is DecisionStatus.ALLOW
    assert status(statement(action, {"AWS": ROLE}), action) is DecisionStatus.NOT_ALLOWED


@SMALL
@given(ACTIONS, st.sampled_from(["*", {"AWS": "*"}, {"AWS": ["*"]}]))
def test_unconditional_wildcard_principal_and_exact_deny(action, principal):
    allow = statement(action, principal)
    assert status(allow, action) is DecisionStatus.ALLOW
    assert status([allow, dict(allow, Effect="Deny")], action) is DecisionStatus.DENY


CONDITIONS = st.sampled_from(
    [
        None,
        {"StringEquals": {"kms:CallerAccount": ACCOUNT}},
        {"StringLike": {"kms:CallerAccount": "*"}},
        {"StringEquals": {"kms:ViaService": "ec2.us-east-1.amazonaws.com"}},
    ]
)


@SMALL
@given(ACTIONS, CONDITIONS, CONDITIONS)
def test_nonidentical_conditional_deny_cannot_become_an_allow(
    action, allow_condition, deny_condition
):
    if allow_condition == deny_condition:
        return
    allow = statement(action, Condition=allow_condition) if allow_condition else statement(action)
    deny = (
        statement(action, Effect="Deny", Condition=deny_condition)
        if deny_condition
        else statement(action, Effect="Deny")
    )
    assert decision([allow, deny], action).status is not DecisionStatus.ALLOW


@SMALL
@given(ACTIONS)
def test_public_wildcard_and_concrete_identity_gates_remain_visible(action):
    public = decision([statement(action)], action)
    gated = decision(
        [statement(action, Condition={"StringEquals": {"aws:SourceAccount": ACCOUNT}})], action
    )
    assert public.status is DecisionStatus.ALLOW and not public.gated_by
    assert gated.status is DecisionStatus.ALLOW
    assert gated.gated_by == (("StringEquals", "aws:SourceAccount", ACCOUNT),)


@SMALL
@given(ACTIONS, st.sampled_from(["kms:ViaService", "aws:SourceVpce"]))
def test_path_gate_is_reported_for_manual_review(action, path_key):
    result = decision(
        [
            statement(
                action,
                Condition={"StringEquals": {path_key: "ec2.us-east-1.amazonaws.com"}},
            )
        ],
        action,
    )
    assert result.status is DecisionStatus.ALLOW
    assert result.gated_by[0][1] == path_key


JSON = st.recursive(
    st.none() | st.booleans() | st.integers(min_value=-2, max_value=2) | st.text(max_size=5),
    lambda children: (
        st.lists(children, max_size=3) | st.dictionaries(st.text(max_size=5), children, max_size=3)
    ),
    max_leaves=10,
)


@SMALL
@given(JSON)
def test_json_like_policy_is_total(value):
    result = evaluate(
        [value],
        "kms:Encrypt",
        KEY,
        principal=ROLE,
        condition_mode=ConditionMode.POSTURE,
    )
    assert isinstance(result.status, DecisionStatus)


@SMALL
@given(JSON)
def test_undecidable_statement_shape_is_total(value):
    result = evaluate(
        [{"Statement": value}],
        "kms:Encrypt",
        KEY,
        principal=ROLE,
        condition_mode=ConditionMode.POSTURE,
    )
    assert isinstance(result.status, DecisionStatus)
    if not value:
        assert result.status is DecisionStatus.UNKNOWN
