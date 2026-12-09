from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.iam.privesc import find_privilege_escalation

ESCALATION_ACTIONS = st.sampled_from(
    (
        "iam:CreateAccessKey",
        "iam:AttachUserPolicy",
        "iam:PutUserPolicy",
        "iam:CreatePolicyVersion",
        "iam:UpdateAssumeRolePolicy",
        "sts:AssumeRole",
        "iam:PassRole",
        "ec2:RunInstances",
    )
)
ALLOW_STATEMENT = st.fixed_dictionaries(
    {"Effect": st.just("Allow"), "Action": ESCALATION_ACTIONS, "Resource": st.just("*")}
)
DENY_STATEMENT = st.fixed_dictionaries(
    {"Effect": st.just("Deny"), "Action": ESCALATION_ACTIONS, "Resource": st.just("*")}
)
ALLOW_STATEMENTS = st.lists(ALLOW_STATEMENT, min_size=0, max_size=5)
DENY_STATEMENTS = st.lists(DENY_STATEMENT, min_size=0, max_size=3)
MIXED_STATEMENTS = st.lists(st.one_of(ALLOW_STATEMENT, DENY_STATEMENT), min_size=0, max_size=6)


def _policy(statements: list[dict]) -> dict:
    return {"Version": "2012-10-17", "Statement": statements}


def _findings(statements: list[dict]) -> frozenset[str]:
    return frozenset(find_privilege_escalation([_policy(statements)]).matched)


@given(ALLOW_STATEMENTS, DENY_STATEMENTS)
def test_adding_unconditional_deny_never_adds_privilege_escalation_findings(
    allows: list[dict], denies: list[dict]
):
    before = _findings(allows)
    after = _findings(allows + denies)

    assert after <= before


@given(ALLOW_STATEMENTS, ESCALATION_ACTIONS)
def test_adding_allow_never_removes_privilege_escalation_findings_without_deny(
    allows: list[dict], action: str
):
    before = _findings(allows)
    after = _findings(allows + [{"Effect": "Allow", "Action": action, "Resource": "*"}])

    assert before <= after


@given(MIXED_STATEMENTS)
def test_statement_order_does_not_change_privilege_escalation_findings(statements: list[dict]):
    reversed_statements = list(reversed(statements))

    assert _findings(statements) == _findings(reversed_statements)
