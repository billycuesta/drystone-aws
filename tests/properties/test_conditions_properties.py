from hypothesis import example, given
from hypothesis import strategies as st

from drystone.facts.iam.admin import is_full_admin
from drystone.facts.iam.conditions import ConditionMode, evaluate_condition
from drystone.facts.iam.decision import DecisionStatus

NEGATED_OPERATORS = st.sampled_from(
    ("StringNotEquals", "StringNotLike", "ArnNotEquals", "ArnNotLike", "NumericNotEquals")
)
POSITIVE_OPERATORS = st.sampled_from(("StringEquals", "StringLike", "ArnEquals", "ArnLike"))
KEYS = st.sampled_from(("aws:PrincipalOrgID", "aws:SourceArn", "aws:username"))
VALUES = st.text(alphabet=tuple("abc123:-*/"), min_size=1, max_size=8)


@example("StringNotEquals", "aws:PrincipalOrgID", "o-1")
@given(NEGATED_OPERATORS, KEYS, VALUES)
def test_negated_missing_key_conditions_do_not_count_as_restricting_gates(
    operator: str, key: str, value: str
):
    result = evaluate_condition({operator: {key: value}}, {}, mode=ConditionMode.POSTURE)

    assert result.status is DecisionStatus.ALLOW
    assert result.gated_by == ()


@example("StringEquals", "aws:PrincipalOrgID", "o-1")
@given(POSITIVE_OPERATORS, KEYS, VALUES)
def test_forallvalues_missing_key_conditions_do_not_count_as_restricting_gates(
    operator: str, key: str, value: str
):
    result = evaluate_condition(
        {f"ForAllValues:{operator}": {key: value}}, {}, mode=ConditionMode.POSTURE
    )

    assert result.status is DecisionStatus.ALLOW
    assert result.gated_by == ()


ANY_OPERATOR = st.sampled_from(
    (
        "StringEquals",
        "StringLike",
        "StringNotEquals",
        "StringNotLike",
        "ArnEquals",
        "ArnLike",
        "ArnNotEquals",
        "ArnNotLike",
        "NumericEquals",
        "NumericNotEquals",
        "DateEquals",
        "Bool",
        "Null",
        "ForAnyValue:StringEquals",
        "ForAnyValue:StringNotEquals",
        "ForAllValues:StringEquals",
        "ForAllValues:StringNotEquals",
        "StringEqualsIfExists",
        "StringNotEqualsIfExists",
        "ForAnyValue:StringEqualsIfExists",
    )
)


@example("ForAnyValue:StringNotEquals", "aws:TagKeys", "x")
@given(ANY_OPERATOR, KEYS, VALUES)
def test_posture_never_returns_not_allowed_for_unfixed_context_keys(
    operator: str, key: str, value: str
):
    """Posture asks whether some request can satisfy the condition.

    A key the context does not fix is chosen by the requester, so no condition on
    it can make the statement unsatisfiable; it is at most a gate to annotate.
    """
    result = evaluate_condition({operator: {key: value}}, {}, mode=ConditionMode.POSTURE)

    assert result.status is not DecisionStatus.NOT_ALLOWED


@example("BoolIfExists", "aws:MultiFactorAuthPresent", "true")
@given(ANY_OPERATOR, st.just("aws:MultiFactorAuthPresent"), VALUES)
def test_a_fixed_absent_key_decides_like_a_request_that_lacks_it(
    operator: str, key: str, value: str
):
    """The no-MFA scenario must behave as a real request without the key.

    POSTURE normally treats an absent key as the requester's choice; a scenario
    that fixes the key as absent is not that, and has to agree with REQUEST mode.
    """
    condition = {operator: {key: value}}

    posture = evaluate_condition(condition, {}, mode=ConditionMode.POSTURE, fixed_absent=(key,))
    request = evaluate_condition(condition, {}, mode=ConditionMode.REQUEST)

    assert posture.status is request.status


@example("FutureOperator", "aws:MultiFactorAuthPresent", "true")
@given(ANY_OPERATOR, st.just("aws:MultiFactorAuthPresent"), VALUES)
def test_an_undecided_no_mfa_scenario_is_never_reported_as_mfa_only(
    operator: str, key: str, value: str
):
    """A without-MFA scenario the evaluator cannot decide must not vanish.

    If neither without-MFA scenario allows the grant and one of them could not be
    decided, the answer is unresolved: claiming "only with MFA" would assert a fact
    the evidence does not show.
    """
    documents = [
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "*:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "*:*",
                    "Resource": "*",
                    "Condition": {operator: {key: value}},
                },
            ],
        }
    ]
    report = is_full_admin(documents)

    if not report.admin_without_mfa and not report.admin_only_with_mfa:
        assert report.status is not DecisionStatus.ALLOW
