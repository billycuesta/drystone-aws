from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.iam.broad_permissions import broad_action_decisions, wildcard_delete_report

ACTIONS = ("iam:DeleteUser", "iam:DeleteRole", "iam:DeleteGroup")
ACTION_STRATEGY = st.sampled_from(ACTIONS)
ALLOW_STATEMENT = st.fixed_dictionaries(
    {"Effect": st.just("Allow"), "Action": ACTION_STRATEGY, "Resource": st.just("*")}
)
DENY_STATEMENT = st.fixed_dictionaries(
    {"Effect": st.just("Deny"), "Action": ACTION_STRATEGY, "Resource": st.just("*")}
)
ALLOW_STATEMENTS = st.lists(ALLOW_STATEMENT, min_size=1, max_size=5)
DENY_STATEMENTS = st.lists(DENY_STATEMENT, min_size=1, max_size=3)
MIXED_STATEMENTS = st.lists(st.one_of(ALLOW_STATEMENT, DENY_STATEMENT), min_size=1, max_size=6)


def _policy(statements: list[dict]) -> dict:
    return {"Version": "2012-10-17", "Statement": statements}


def _broad_actions(statements: list[dict]) -> frozenset[str]:
    allowed, unknowns, _ = broad_action_decisions(
        _policy(statements), ACTIONS, partition="aws", account_id="123456789012"
    )
    assert unknowns == []
    return frozenset(allowed)


def _wildcard_delete_actions(statements: list[dict]) -> frozenset[str]:
    report = wildcard_delete_report(_policy(statements), partition="aws", account_id="123456789012")
    assert report.unknown == ()
    return report.allowed


@given(ALLOW_STATEMENTS, ACTION_STRATEGY)
def test_adding_allow_never_removes_broad_action_decisions_without_deny(
    allows: list[dict], action: str
):
    before = _broad_actions(allows)
    after = _broad_actions(allows + [{"Effect": "Allow", "Action": action, "Resource": "*"}])

    assert before <= after


@given(ALLOW_STATEMENTS, DENY_STATEMENTS)
def test_adding_unconditional_wildcard_deny_only_removes_broad_action_decisions(
    allows: list[dict], denies: list[dict]
):
    before = _broad_actions(allows)
    after = _broad_actions(allows + denies)

    assert after <= before


@given(MIXED_STATEMENTS)
def test_statement_order_does_not_change_broad_action_decisions(statements: list[dict]):
    assert _broad_actions(statements) == _broad_actions(list(reversed(statements)))


@given(ALLOW_STATEMENTS, ACTION_STRATEGY)
def test_adding_allow_never_removes_wildcard_delete_findings_without_deny(
    allows: list[dict], action: str
):
    before = _wildcard_delete_actions(allows)
    after = _wildcard_delete_actions(
        allows + [{"Effect": "Allow", "Action": action, "Resource": "*"}]
    )

    assert before <= after


@given(ALLOW_STATEMENTS, DENY_STATEMENTS)
def test_adding_unconditional_wildcard_deny_only_removes_wildcard_delete_findings(
    allows: list[dict], denies: list[dict]
):
    before = _wildcard_delete_actions(allows)
    after = _wildcard_delete_actions(allows + denies)

    assert after <= before


@given(MIXED_STATEMENTS)
def test_statement_order_does_not_change_wildcard_delete_findings(statements: list[dict]):
    assert _wildcard_delete_actions(statements) == _wildcard_delete_actions(
        list(reversed(statements))
    )
