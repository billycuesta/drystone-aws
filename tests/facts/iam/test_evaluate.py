import pytest

from drystone.facts.iam.conditions import ConditionMode
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.evaluate import effective_actions_allowed, evaluate


def policy(effect, action, resource="*", **extra):
    statement = {"Effect": effect, "Action": action, "Resource": resource, **extra}
    return {"Statement": statement}


RESOURCE_ARN = "arn:aws:ecr:us-east-1:123456789012:repository/payments"
TARGET_PRINCIPAL = "arn:aws:iam::210987654321:root"
OTHER_PRINCIPAL = "arn:aws:iam::109876543210:root"


def resource_policy(effect, action=None, *, principal=None, not_principal=None, **extra):
    statement = {"Effect": effect, "Resource": RESOURCE_ARN, **extra}
    if action is not None:
        statement["Action"] = action
    if principal is not None:
        statement["Principal"] = {"AWS": principal}
    if not_principal is not None:
        statement["NotPrincipal"] = {"AWS": not_principal}
    return {"Statement": statement}


def resource_decision(
    policies,
    *,
    action="ecr:BatchGetImage",
    resource=RESOURCE_ARN,
    principal=TARGET_PRINCIPAL,
    principal_type="AWS",
):
    return evaluate(
        policies,
        action,
        resource,
        principal=principal,
        principal_type=principal_type,
        condition_mode=ConditionMode.POSTURE,
    )


@pytest.mark.parametrize(
    ("policies", "action", "resource", "expected"),
    [
        ([policy("Allow", "iam:*")], "iam:GetUser", "*", DecisionStatus.ALLOW),
        ([policy("Allow", "iam:*")], "sts:AssumeRole", "*", DecisionStatus.NOT_ALLOWED),
        (
            [{"Statement": {"Effect": "Allow", "NotAction": "iam:GetUser", "Resource": "*"}}],
            "sts:AssumeRole",
            "*",
            DecisionStatus.ALLOW,
        ),
        (
            [{"Statement": {"Effect": "Allow", "NotAction": "iam:GetUser", "Resource": "*"}}],
            "iam:GetUser",
            "*",
            DecisionStatus.NOT_ALLOWED,
        ),
        (
            [
                policy("Allow", "*"),
                {
                    "Statement": {
                        "Effect": "Deny",
                        "Action": "*",
                        "NotResource": "arn:aws:s3:::safe",
                    }
                },
            ],
            "iam:GetUser",
            "*",
            DecisionStatus.DENY,
        ),
        (
            [policy("Allow", "*"), policy("Deny", "iam:GetUser")],
            "iam:GetUser",
            "*",
            DecisionStatus.DENY,
        ),
    ],
)
def test_identity_policy_evaluation(policies, action, resource, expected):
    assert evaluate(policies, action, resource).status is expected


def test_allow_condition_unknown_propagates_unknown():
    decision = evaluate(
        [policy("Allow", "*", Condition={"UnsupportedOperator": {"key": "x"}})],
        "iam:GetUser",
    )
    assert decision.status is DecisionStatus.UNKNOWN
    assert decision.reason


def test_known_allow_survives_unknown_allow_but_unknown_deny_does_not():
    known = policy("Allow", "iam:GetUser")
    uncertain_allow = policy("Allow", "*", Condition={"UnknownOperator": {"key": "x"}})
    assert evaluate([known, uncertain_allow], "iam:GetUser").status is DecisionStatus.ALLOW
    uncertain_deny = policy("Deny", "*", Condition={"UnknownOperator": {"key": "x"}})
    assert evaluate([known, uncertain_deny], "iam:GetUser").status is DecisionStatus.UNKNOWN


def test_conditional_deny_without_allow_is_not_allowed():
    deny = resource_policy(
        "Deny",
        "ecr:BatchGetImage",
        principal="*",
        Condition={"StringEquals": {"aws:PrincipalOrgID": "o-other"}},
    )
    assert resource_decision([deny]).status is DecisionStatus.NOT_ALLOWED


def test_uncertain_allow_cannot_be_discarded_when_only_a_gated_allow_is_known():
    gated = resource_policy(
        "Allow",
        "ecr:BatchGetImage",
        principal="*",
        Condition={"StringEquals": {"aws:PrincipalOrgID": "o-own"}},
    )
    uncertain = resource_policy(
        "Allow", "ecr:BatchGetImage", principal="*", Condition={"UnsupportedOperator": {"key": "x"}}
    )
    assert resource_decision([gated, uncertain]).status is DecisionStatus.UNKNOWN


def test_malformed_policy_cannot_be_discarded_by_an_unconditional_allow():
    known = resource_policy("Allow", "ecr:BatchGetImage", principal="*")
    assert resource_decision([known, "{invalid-json"]).status is DecisionStatus.UNKNOWN


def test_resource_policy_evaluation_matches_principal_and_notprincipal():
    allow_specific = resource_policy("Allow", "ecr:BatchGetImage", principal=TARGET_PRINCIPAL)
    assert resource_decision([allow_specific]).status is DecisionStatus.ALLOW
    assert (
        resource_decision([allow_specific], principal=OTHER_PRINCIPAL).status
        is DecisionStatus.NOT_ALLOWED
    )

    allow_except = resource_policy("Allow", "ecr:BatchGetImage", not_principal=TARGET_PRINCIPAL)
    assert (
        resource_decision([allow_except], principal=OTHER_PRINCIPAL).status is DecisionStatus.ALLOW
    )
    assert resource_decision([allow_except]).status is DecisionStatus.NOT_ALLOWED


def test_resource_policy_notaction_and_deny_precedence_are_principal_scoped():
    allow_except = resource_policy("Allow", principal="*", NotAction="ecr:SetRepositoryPolicy")
    assert resource_decision([allow_except]).status is DecisionStatus.ALLOW
    assert (
        resource_decision([allow_except], action="ecr:SetRepositoryPolicy").status
        is DecisionStatus.NOT_ALLOWED
    )
    deny = resource_policy("Deny", "ecr:BatchGetImage", principal=TARGET_PRINCIPAL)
    assert resource_decision([allow_except, deny]).status is DecisionStatus.DENY


def test_resource_policy_posture_conditions_report_static_gates():
    conditional = resource_policy(
        "Allow",
        "ecr:BatchGetImage",
        principal="*",
        Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
    )
    decision = resource_decision([conditional])
    assert decision.status is DecisionStatus.ALLOW
    assert decision.gated_by == (("StringEquals", "aws:PrincipalOrgID", "o-example"),)


def test_resource_policy_principal_type_and_account_root_matching():
    service_selector = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"Service": TARGET_PRINCIPAL},
            "Action": "ecr:BatchGetImage",
            "Resource": RESOURCE_ARN,
        }
    }
    assert resource_decision([service_selector]).status is DecisionStatus.NOT_ALLOWED

    account_root = resource_policy(
        "Allow", "ecr:BatchGetImage", principal="arn:aws:iam::210987654321:root"
    )
    assumed_role = "arn:aws:sts::210987654321:assumed-role/Deployer/session"
    assert resource_decision([account_root], principal=assumed_role).status is DecisionStatus.ALLOW


def test_principal_wildcards_do_not_cross_principal_types():
    service_allow = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"Service": "*"},
            "Action": "ecr:BatchGetImage",
            "Resource": RESOURCE_ARN,
        }
    }
    assert resource_decision([service_allow]).status is DecisionStatus.NOT_ALLOWED
    assert (
        resource_decision(
            [service_allow], principal="ecr.amazonaws.com", principal_type="Service"
        ).status
        is DecisionStatus.ALLOW
    )

    service_notprincipal = {
        "Statement": {
            "Effect": "Allow",
            "NotPrincipal": {"Service": "*"},
            "Action": "ecr:BatchGetImage",
            "Resource": RESOURCE_ARN,
        }
    }
    assert resource_decision([service_notprincipal]).status is DecisionStatus.ALLOW
    assert (
        resource_decision(
            [service_notprincipal], principal="ecr.amazonaws.com", principal_type="Service"
        ).status
        is DecisionStatus.NOT_ALLOWED
    )

    aws_allow = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": "*"},
            "Action": "ecr:BatchGetImage",
            "Resource": RESOURCE_ARN,
        }
    }
    assert (
        resource_decision(
            [aws_allow], principal="ecr.amazonaws.com", principal_type="Service"
        ).status
        is DecisionStatus.NOT_ALLOWED
    )

    aws_notprincipal = {
        "Statement": {
            "Effect": "Allow",
            "NotPrincipal": {"AWS": "*"},
            "Action": "ecr:BatchGetImage",
            "Resource": RESOURCE_ARN,
        }
    }
    assert (
        resource_decision(
            [aws_notprincipal], principal="ecr.amazonaws.com", principal_type="Service"
        ).status
        is DecisionStatus.ALLOW
    )
    assert resource_decision([aws_notprincipal]).status is DecisionStatus.NOT_ALLOWED


def test_resource_policy_resource_and_notresource_are_scoped():
    other_resource = "arn:aws:ecr:us-east-1:123456789012:repository/other"
    explicit_other = resource_policy(
        "Allow", "ecr:BatchGetImage", principal="*", Resource=other_resource
    )
    assert resource_decision([explicit_other]).status is DecisionStatus.NOT_ALLOWED

    excluded_resource = {
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "ecr:BatchGetImage",
            "NotResource": RESOURCE_ARN,
        }
    }
    assert resource_decision([excluded_resource]).status is DecisionStatus.NOT_ALLOWED
    assert (
        resource_decision([excluded_resource], resource=other_resource).status
        is DecisionStatus.ALLOW
    )


def test_resource_policy_missing_resource_remains_unknown():
    document = {
        "Statement": {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "ecr:BatchGetImage",
        }
    }
    decision = resource_decision([document])
    assert decision.status is DecisionStatus.UNKNOWN
    assert "Resource or NotResource" in decision.reason


def test_resource_policy_unsupported_and_malformed_principals_are_unknown():
    unsupported = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"UnknownType": "principal"},
            "Action": "ecr:BatchGetImage",
            "Resource": RESOURCE_ARN,
        }
    }
    result = resource_decision([unsupported])
    assert result.status is DecisionStatus.UNKNOWN
    assert "principal type" in result.reason.lower()

    malformed = {
        "Statement": {
            "Effect": "Allow",
            "Principal": 123,
            "Action": "ecr:BatchGetImage",
            "Resource": RESOURCE_ARN,
        }
    }
    assert resource_decision([malformed]).status is DecisionStatus.UNKNOWN
    assert resource_decision(["{invalid-json"]).status is DecisionStatus.UNKNOWN


def test_conditional_deny_in_posture_mode_is_not_treated_as_definite_allow():
    allow = resource_policy("Allow", "ecr:BatchGetImage", principal="*")
    conditional_deny = resource_policy(
        "Deny",
        "ecr:BatchGetImage",
        principal="*",
        Condition={"StringEquals": {"aws:PrincipalOrgID": "o-blocked"}},
    )
    decision = resource_decision([allow, conditional_deny])
    assert decision.status is DecisionStatus.UNKNOWN
    assert "Deny statement" in decision.reason


@pytest.mark.parametrize(
    "condition,expected",
    [
        ({"Bool": {"aws:SecureTransport": "false"}}, DecisionStatus.ALLOW),
        ({"BoolIfExists": {"aws:SecureTransport": "false"}}, DecisionStatus.UNKNOWN),
        ({"Bool": {"aws:SecureTransport": "true"}}, DecisionStatus.UNKNOWN),
        ({"StringEquals": {"aws:SourceVpc": "vpc-1"}}, DecisionStatus.UNKNOWN),
        ({"StringNotEquals": {"aws:PrincipalOrgID": "o-other"}}, DecisionStatus.UNKNOWN),
        (
            {"Bool": {"aws:SecureTransport": "false", "aws:MultiFactorAuthPresent": "false"}},
            DecisionStatus.UNKNOWN,
        ),
    ],
)
def test_only_exact_tls_false_deny_can_be_avoided_in_posture(condition, expected):
    allow = resource_policy("Allow", "ecr:BatchGetImage", principal="*")
    deny = resource_policy("Deny", "ecr:BatchGetImage", principal="*", Condition=condition)
    assert resource_decision([allow, deny]).status is expected


def test_tls_false_deny_still_applies_to_a_fixed_plaintext_request():
    allow = resource_policy("Allow", "ecr:BatchGetImage", principal="*")
    deny = resource_policy(
        "Deny",
        "ecr:BatchGetImage",
        principal="*",
        Condition={"Bool": {"aws:SecureTransport": "false"}},
    )
    decision = evaluate(
        [allow, deny],
        "ecr:BatchGetImage",
        RESOURCE_ARN,
        context={"aws:SecureTransport": "false"},
        principal=TARGET_PRINCIPAL,
        condition_mode=ConditionMode.POSTURE,
    )
    assert decision.status is DecisionStatus.DENY


def test_unconditional_allow_clears_gates_from_other_allow_statements():
    conditional = resource_policy(
        "Allow",
        "ecr:BatchGetImage",
        principal="*",
        Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
    )
    unconditional = resource_policy("Allow", "ecr:BatchGetImage", principal="*")

    for documents in ([conditional, unconditional], [unconditional, conditional]):
        decision = resource_decision(documents)
        assert decision.status is DecisionStatus.ALLOW
        assert decision.gated_by == ()


def test_identity_policy_call_without_resource_principal_preserves_current_behavior():
    identity_allow = policy("Allow", "iam:GetUser")
    document = resource_policy("Allow", "ecr:BatchGetImage", principal=OTHER_PRINCIPAL)
    assert evaluate([identity_allow], "iam:GetUser").status is DecisionStatus.ALLOW
    assert evaluate([document], "ecr:BatchGetImage", RESOURCE_ARN).status is DecisionStatus.ALLOW
    conditional = policy(
        "Allow",
        "iam:GetUser",
        Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
    )
    assert evaluate([conditional], "iam:GetUser").status is DecisionStatus.NOT_ALLOWED


def test_effective_actions_allowed():
    result = effective_actions_allowed(
        [policy("Allow", ["iam:Get*", "sts:AssumeRole"])],
        ["iam:GetUser", "iam:DeleteUser"],
    )
    assert result["iam:GetUser"].status is DecisionStatus.ALLOW
    assert result["iam:DeleteUser"].status is DecisionStatus.NOT_ALLOWED


_ROLE_PREFIX = "arn:aws:iam::123456789012:role/"
_VARIABLE_ROLE = _ROLE_PREFIX + "${aws:username}"
_EXAMPLE_ROLE = _ROLE_PREFIX + "example"
_ROLE_ACTION = "iam:PassRole"


def test_variable_resource_deny_is_unresolved_even_with_request_context():
    decision = evaluate(
        [policy("Allow", _ROLE_ACTION), policy("Deny", _ROLE_ACTION, _VARIABLE_ROLE)],
        _ROLE_ACTION,
        _EXAMPLE_ROLE,
        context={"aws:username": "example"},
    )
    assert decision.status is DecisionStatus.UNKNOWN
    assert (
        decision.reason
        == "Deny statement could apply: resource selector uses an unresolved policy variable"
    )


@pytest.mark.parametrize("effect", ["Allow", "Deny"])
@pytest.mark.parametrize("field", ["Resource", "NotResource"])
def test_unmatched_resource_variable_makes_applicability_unknown(effect, field):
    document = {"Statement": {"Effect": effect, "Action": _ROLE_ACTION, field: _VARIABLE_ROLE}}
    documents = [document] if effect == "Allow" else [policy("Allow", _ROLE_ACTION), document]
    decision = evaluate(documents, _ROLE_ACTION, _EXAMPLE_ROLE)
    assert decision.status is DecisionStatus.UNKNOWN
    assert decision.reason == (
        f"{effect} statement could apply: resource selector uses an unresolved policy variable"
    )


@pytest.mark.parametrize(
    ("field", "expected"),
    [("Resource", DecisionStatus.ALLOW), ("NotResource", DecisionStatus.NOT_ALLOWED)],
)
@pytest.mark.parametrize("matching_element", [_EXAMPLE_ROLE, _ROLE_PREFIX + "*"])
def test_definite_selector_match_takes_precedence_over_unresolved_variable(
    field, expected, matching_element
):
    document = {
        "Statement": {
            "Effect": "Allow",
            "Action": _ROLE_ACTION,
            field: [_ROLE_PREFIX + "${aws:userid}", matching_element],
        }
    }
    decision = evaluate([document], _ROLE_ACTION, _EXAMPLE_ROLE)
    assert decision.status is expected
    assert decision.reason is None


@pytest.mark.parametrize(
    ("pattern", "resource", "expected"),
    [
        ("${*}", "*", DecisionStatus.ALLOW),
        ("${*}", "example", DecisionStatus.NOT_ALLOWED),
        ("${?}", "?", DecisionStatus.ALLOW),
        ("${?}", "a", DecisionStatus.NOT_ALLOWED),
        ("${$}", "$", DecisionStatus.ALLOW),
        ("${$}", "example", DecisionStatus.NOT_ALLOWED),
        ("exam*", "example", DecisionStatus.ALLOW),
        ("other*", "example", DecisionStatus.NOT_ALLOWED),
    ],
)
def test_resource_selectors_without_real_variables_are_unchanged(pattern, resource, expected):
    decision = evaluate(
        [policy("Allow", _ROLE_ACTION, _ROLE_PREFIX + pattern)],
        _ROLE_ACTION,
        _ROLE_PREFIX + resource,
    )
    assert decision.status is expected
    assert decision.reason is None


def test_unmatched_resource_variable_preserves_definite_policy_outcomes():
    uncertain_allow = policy("Allow", _ROLE_ACTION, _VARIABLE_ROLE)
    uncertain_deny = policy("Deny", _ROLE_ACTION, _VARIABLE_ROLE)
    known_allow = policy("Allow", _ROLE_ACTION)
    known_deny = policy("Deny", _ROLE_ACTION)

    assert (
        evaluate([uncertain_deny], _ROLE_ACTION, _EXAMPLE_ROLE).status is DecisionStatus.NOT_ALLOWED
    )
    assert (
        evaluate([uncertain_allow, known_allow], _ROLE_ACTION, _EXAMPLE_ROLE).status
        is DecisionStatus.ALLOW
    )
    assert (
        evaluate([known_allow, uncertain_deny, known_deny], _ROLE_ACTION, _EXAMPLE_ROLE).status
        is DecisionStatus.DENY
    )


def test_unmatched_resource_variable_does_not_override_a_definite_statement_mismatch():
    document = policy(
        "Allow",
        _ROLE_ACTION,
        _VARIABLE_ROLE,
        Principal=TARGET_PRINCIPAL,
        Condition={"StringEquals": {"aws:username": "expected"}},
    )

    for action, principal, context in (
        ("iam:GetRole", TARGET_PRINCIPAL, {"aws:username": "expected"}),
        (_ROLE_ACTION, OTHER_PRINCIPAL, {"aws:username": "expected"}),
        (_ROLE_ACTION, TARGET_PRINCIPAL, {"aws:username": "other"}),
    ):
        decision = evaluate([document], action, _EXAMPLE_ROLE, context, principal=principal)
        assert decision.status is DecisionStatus.NOT_ALLOWED
        assert decision.reason is None


_WORKLOAD_ROLE = _ROLE_PREFIX + "workload-role"
_INCOMPLETE_IAM_ARN = "arn:aws:iam::123456789012"


@pytest.mark.parametrize("effect", ["Allow", "Deny"])
@pytest.mark.parametrize("field", ["Resource", "NotResource"])
@pytest.mark.parametrize("selector", ["arn:aws:iam", "arn:aws:iam:", _INCOMPLETE_IAM_ARN])
def test_unmatched_incomplete_resource_arn_makes_applicability_unknown(effect, field, selector):
    document = {"Statement": {"Effect": effect, "Action": _ROLE_ACTION, field: selector}}
    documents = [document] if effect == "Allow" else [policy("Allow", "*"), document]
    decision = evaluate(documents, _ROLE_ACTION, _WORKLOAD_ROLE)
    assert decision.status is DecisionStatus.UNKNOWN
    assert (
        decision.reason == f"{effect} statement could apply: resource selector is an incomplete ARN"
    )


@pytest.mark.parametrize(
    ("selector", "expected"),
    [
        ("*", DecisionStatus.DENY),
        (_WORKLOAD_ROLE, DecisionStatus.DENY),
        (_EXAMPLE_ROLE, DecisionStatus.ALLOW),
        (_INCOMPLETE_IAM_ARN + ":*", DecisionStatus.DENY),
    ],
)
def test_pass_role_deny_with_wildcard_or_complete_arn_is_unchanged(selector, expected):
    decision = evaluate(
        [policy("Allow", "*"), policy("Deny", _ROLE_ACTION, selector)], _ROLE_ACTION, _WORKLOAD_ROLE
    )
    assert decision.status is expected
    assert decision.reason is None


@pytest.mark.parametrize(
    ("field", "expected"),
    [("Resource", DecisionStatus.DENY), ("NotResource", DecisionStatus.ALLOW)],
)
@pytest.mark.parametrize("resource", [_WORKLOAD_ROLE, _INCOMPLETE_IAM_ARN])
def test_literal_match_takes_precedence_over_unmatched_incomplete_arn(field, expected, resource):
    deny = {
        "Statement": {
            "Effect": "Deny",
            "Action": _ROLE_ACTION,
            field: ["arn:aws:iam", resource],
        }
    }
    decision = evaluate([policy("Allow", "*"), deny], _ROLE_ACTION, resource)
    assert decision.status is expected
    assert decision.reason is None


@pytest.mark.parametrize("field", ["Resource", "NotResource"])
def test_incomplete_arn_does_not_override_a_definite_condition_mismatch(field):
    deny = {
        "Statement": {
            "Effect": "Deny",
            "Action": _ROLE_ACTION,
            field: _INCOMPLETE_IAM_ARN,
            "Condition": {"StringEquals": {"aws:username": "expected"}},
        }
    }
    decision = evaluate(
        [policy("Allow", "*"), deny], _ROLE_ACTION, _WORKLOAD_ROLE, {"aws:username": "other"}
    )
    assert decision.status is DecisionStatus.ALLOW
    assert decision.reason is None


_VARIABLE_PATH_ROLE = _VARIABLE_ROLE + "/worker"


@pytest.mark.parametrize("mode", list(ConditionMode))
@pytest.mark.parametrize("effect", ["Allow", "Deny"])
@pytest.mark.parametrize("field", ["Resource", "NotResource"])
def test_literal_resource_variable_does_not_decide_applicability(mode, effect, field):
    document = {"Statement": {"Effect": effect, "Action": _ROLE_ACTION, field: _VARIABLE_PATH_ROLE}}
    documents = [document] if effect == "Allow" else [policy("Allow", "*"), document]
    decision = evaluate(
        documents, _ROLE_ACTION, _VARIABLE_PATH_ROLE, {"aws:username": "alice"}, condition_mode=mode
    )
    assert decision.status is DecisionStatus.UNKNOWN
    assert decision.reason == (
        f"{effect} statement could apply: resource selector uses an unresolved policy variable"
    )


@pytest.mark.parametrize("mode", list(ConditionMode))
@pytest.mark.parametrize("field", ["Resource", "NotResource"])
def test_condition_mismatch_rules_out_deny_with_literal_resource_variable(mode, field):
    deny = {
        "Statement": {
            "Effect": "Deny",
            "Action": _ROLE_ACTION,
            field: _VARIABLE_PATH_ROLE,
            "Condition": {"StringEquals": {"aws:username": "bob"}},
        }
    }
    decision = evaluate(
        [policy("Allow", "*"), deny],
        _ROLE_ACTION,
        _VARIABLE_PATH_ROLE,
        {"aws:username": "alice"},
        condition_mode=mode,
    )
    assert decision.status is DecisionStatus.ALLOW
    assert decision.reason is None


@pytest.mark.parametrize("mode", list(ConditionMode))
@pytest.mark.parametrize(
    ("field", "expected"),
    [("Resource", DecisionStatus.ALLOW), ("NotResource", DecisionStatus.NOT_ALLOWED)],
)
@pytest.mark.parametrize("matching_element", ["*", _ROLE_PREFIX + "${$}{aws:username}/worker"])
def test_definite_selector_still_wins_over_literal_resource_variable(
    mode, field, expected, matching_element
):
    document = {
        "Statement": {
            "Effect": "Allow",
            "Action": _ROLE_ACTION,
            field: [_VARIABLE_PATH_ROLE, matching_element],
        }
    }
    decision = evaluate([document], _ROLE_ACTION, _VARIABLE_PATH_ROLE, condition_mode=mode)
    assert decision.status is expected
    assert decision.reason is None
