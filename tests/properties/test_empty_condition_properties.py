"""PI-1: an empty Condition block may never change a lib decision.

AWS treats ``"Condition": {}`` as no condition at all, so every lib must answer
exactly what it answers when the key is absent. Each decision point used to read
that key as "present or absent", so a Deny written with an empty block stopped
cancelling and the finding reported a FAIL the account does not have. This
property is the general version of that rule: for any statement set, injecting an
empty Condition into every statement is a no-op for every lib that decides one.
"""

from typing import Any

from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.iam.admin import is_full_admin
from drystone.facts.iam.assume_graph import identity_assume_state
from drystone.facts.iam.broad_permissions import broad_action_report, wildcard_delete_report
from drystone.facts.iam.decision import Decision
from drystone.facts.iam.evaluate import evaluate
from drystone.facts.iam.privesc import find_privilege_escalation
from drystone.facts.iam.trust import is_publicly_assumable

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/Admin"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/alice"
ACTIONS = st.sampled_from(
    ("*", "iam:*", "iam:DeactivateMFADevice", "iam:DeleteAccessKey", "iam:DeleteLoginProfile")
)
RESOURCES = st.sampled_from(("*", "arn:aws:iam::123456789012:role/Admin", "user/alice"))
STATEMENTS = st.lists(
    st.fixed_dictionaries(
        {
            "Effect": st.sampled_from(("Allow", "Deny")),
            "Action": ACTIONS,
            "Resource": RESOURCES,
        }
    ),
    min_size=1,
    max_size=4,
)
CANDIDATE_ACTIONS = ("iam:DeleteAccessKey", "iam:DeleteLoginProfile", "iam:DeactivateMFADevice")


def _policy(statements: list[dict[str, Any]]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": [dict(item) for item in statements]}


def _with_empty_conditions(statements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [dict(statement, Condition={}) for statement in statements]


def _shape(decision: Decision) -> tuple[Any, ...]:
    return (decision.status, decision.reason, decision.gated_by)


def _decisions(statements: list[dict[str, Any]]) -> dict[str, Any]:
    document = _policy(statements)
    policies = [document]
    admin = is_full_admin(policies)
    deletes = wildcard_delete_report(document, partition="aws", account_id=ACCOUNT)
    broad = broad_action_report(document, CANDIDATE_ACTIONS, partition="aws", account_id=ACCOUNT)
    privesc = find_privilege_escalation(policies)
    assume = identity_assume_state(policies, ROLE_ARN)
    return {
        "evaluate_direct": _shape(evaluate(policies, "iam:DeleteAccessKey", "*")),
        "evaluate_role": _shape(evaluate(policies, "iam:PassRole", ROLE_ARN)),
        "evaluate_user": _shape(evaluate(policies, "iam:DeactivateMFADevice", USER_ARN)),
        "admin": (admin.status, admin.admin_without_mfa, admin.admin_only_with_mfa, admin.gated_by),
        "deletes": (deletes.allowed, deletes.unknown, deletes.gated_by),
        "broad": (broad.allowed, broad.unknown, broad.gated_by),
        "privesc": (
            privesc.exploitable_without_mfa,
            privesc.only_with_mfa,
            dict(privesc.unknown),
            dict(privesc.gated_by),
        ),
        "assume": (assume.state, assume.notes, assume.reason, assume.conditional_denies),
        "public_trust": is_publicly_assumable(document),
    }


@given(STATEMENTS)
def test_adding_an_empty_condition_block_changes_no_lib_decision(statements: list[dict]) -> None:
    """Every lib reads `"Condition": {}` exactly as if the key were absent."""
    plain = _decisions(statements)
    emptied = _decisions(_with_empty_conditions(statements))

    assert emptied == plain
