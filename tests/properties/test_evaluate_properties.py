from itertools import permutations

from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.evaluate import evaluate

ACTIONS = st.sampled_from(("iam:GetUser", "iam:DeleteUser", "sts:AssumeRole"))
RESOURCES = st.sampled_from(("*", "arn:aws:iam::123456789012:user/alice"))
ALLOW_ACTIONS = st.lists(ACTIONS, min_size=1, max_size=3, unique=True)
STATEMENTS = st.lists(
    st.fixed_dictionaries(
        {
            "Effect": st.sampled_from(("Allow", "Deny")),
            "Action": ACTIONS,
            "Resource": RESOURCES,
        }
    ),
    min_size=0,
    max_size=5,
)
ALLOW_STATEMENTS = st.lists(
    st.fixed_dictionaries({"Effect": st.just("Allow"), "Action": ACTIONS, "Resource": RESOURCES}),
    min_size=0,
    max_size=5,
)


def _policy(statements: list[dict]) -> dict:
    return {"Version": "2012-10-17", "Statement": statements}


@given(STATEMENTS, ACTIONS, RESOURCES)
def test_unconditional_wildcard_deny_for_action_never_yields_allow(
    statements: list[dict], action: str, resource: str
):
    deny_all = {"Effect": "Deny", "Action": action, "Resource": "*"}

    decision = evaluate([_policy(statements + [deny_all])], action, resource)

    assert decision.status is not DecisionStatus.ALLOW


@given(ALLOW_STATEMENTS, ACTIONS, RESOURCES)
def test_adding_allow_statement_never_turns_allow_into_not_allowed_without_deny(
    statements: list[dict], action: str, resource: str
):
    before = evaluate([_policy(statements)], action, resource).status
    after = evaluate(
        [_policy(statements + [{"Effect": "Allow", "Action": action, "Resource": resource}])],
        action,
        resource,
    ).status

    assert not (before is DecisionStatus.ALLOW and after is not DecisionStatus.ALLOW)


@given(STATEMENTS, ACTIONS, RESOURCES)
def test_statement_order_does_not_change_decision(
    statements: list[dict], action: str, resource: str
):
    base = evaluate([_policy(statements)], action, resource)

    for ordered in tuple(permutations(statements))[:8]:
        decision = evaluate([_policy(list(ordered))], action, resource)
        assert decision.status is base.status
        assert decision.reason == base.reason
