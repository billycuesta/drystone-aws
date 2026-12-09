from datetime import UTC, datetime

import pytest

from drystone.facts.iam.conditions import (
    ConditionMode,
    concrete_condition_operator_gap,
    concrete_condition_restriction_gap,
    evaluate_condition,
    has_concrete_condition_restriction,
    is_mfa_only_condition,
)
from drystone.facts.iam.decision import DecisionStatus


@pytest.mark.parametrize(
    ("operator", "expected", "actual", "result"),
    [
        ("StringEquals", ["a", "b"], "b", DecisionStatus.ALLOW),
        # AWS uses NOR for multiple values of negated matching operators.
        ("StringNotEquals", ["a", "b"], "a", DecisionStatus.NOT_ALLOWED),
        ("StringNotEquals", ["a", "b"], "c", DecisionStatus.ALLOW),
        ("StringEqualsIgnoreCase", "MFA", "mfa", DecisionStatus.ALLOW),
        ("StringLike", "arn:aws:iam::*:role/*", "arn:aws:iam::123:role/a", DecisionStatus.ALLOW),
        ("StringNotLike", "arn:aws:iam::*:user/*", "arn:aws:iam::123:role/a", DecisionStatus.ALLOW),
        ("NumericGreaterThanEquals", "2", "3", DecisionStatus.ALLOW),
        ("NumericLessThan", "4", "3", DecisionStatus.ALLOW),
        ("NumericNotEquals", ["1", "2"], "2", DecisionStatus.NOT_ALLOWED),
        ("DateLessThan", "2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z", DecisionStatus.ALLOW),
        ("DateNotEquals", "2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z", DecisionStatus.ALLOW),
        ("Bool", "false", "FALSE", DecisionStatus.ALLOW),
        ("ArnLike", "arn:aws:iam::*:role/*", "arn:aws:iam::123:role/x", DecisionStatus.ALLOW),
        (
            "ArnNotEquals",
            ["arn:aws:iam::1:root", "arn:aws:iam::2:root"],
            "arn:aws:iam::1:root",
            DecisionStatus.NOT_ALLOWED,
        ),
        ("ArnNotLike", "arn:aws:iam::*:user/*", "arn:aws:iam::1:role/x", DecisionStatus.ALLOW),
        ("IpAddress", "10.0.0.0/8", "10.1.2.3", DecisionStatus.ALLOW),
        ("NotIpAddress", ["10.0.0.0/8"], "192.0.2.1", DecisionStatus.ALLOW),
        ("NotIpAddress", ["10.0.0.0/8"], "10.1.2.3", DecisionStatus.NOT_ALLOWED),
        ("Null", "true", None, DecisionStatus.ALLOW),
        ("Null", "false", "present", DecisionStatus.ALLOW),
    ],
)
def test_supported_operators(operator, expected, actual, result):
    context = {} if operator == "Null" and expected == "true" else {"key": actual}
    condition = {operator: {"key": expected}}
    assert evaluate_condition(condition, context).status is result


def test_multiple_condition_keys_are_anded():
    condition = {
        "StringEquals": {"a": "yes", "b": "yes"},
        "Bool": {"c": "true"},
    }
    assert evaluate_condition(condition, {"a": "yes", "b": "no", "c": "true"}).status is (
        DecisionStatus.NOT_ALLOWED
    )


@pytest.mark.parametrize(
    ("operator", "context", "expected"),
    [
        ("ForAllValues:StringEquals", {"tags": []}, DecisionStatus.ALLOW),
        ("ForAnyValue:StringEquals", {"tags": []}, DecisionStatus.NOT_ALLOWED),
        ("ForAllValues:StringLike", {"tags": ["prod-a", "prod-b"]}, DecisionStatus.ALLOW),
        ("ForAnyValue:StringLike", {"tags": ["dev", "prod-a"]}, DecisionStatus.ALLOW),
        ("ForAllValues:StringNotEquals", {"tags": ["a", "c"]}, DecisionStatus.NOT_ALLOWED),
        ("ForAnyValue:StringNotEquals", {"tags": ["a", "c"]}, DecisionStatus.ALLOW),
        ("ForAnyValue:StringEquals", {}, DecisionStatus.NOT_ALLOWED),
        ("ForAllValues:StringEquals", {}, DecisionStatus.ALLOW),
    ],
)
def test_set_qualifiers(operator, context, expected):
    assert evaluate_condition({operator: {"tags": ["a", "prod-*"]}}, context).status is expected


def test_ifexists_with_missing_key_is_true():
    result = evaluate_condition({"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-example"}}, {})
    assert result.status is DecisionStatus.ALLOW


def test_negated_ifexists_with_missing_key_is_true():
    result = evaluate_condition({"StringNotEqualsIfExists": {"key": "x"}}, {})
    assert result.status is DecisionStatus.ALLOW


def test_missing_key_negated_operator_matches_by_aws_semantics():
    assert evaluate_condition({"StringNotEquals": {"key": ["a", "b"]}}, {}).status is (
        DecisionStatus.ALLOW
    )


def test_mfa_bool_false_true_and_missing():
    condition = {"Bool": {"aws:MultiFactorAuthPresent": "false"}}
    assert evaluate_condition(condition, {"aws:MultiFactorAuthPresent": "false"}).status is (
        DecisionStatus.ALLOW
    )
    assert evaluate_condition(condition, {"aws:MultiFactorAuthPresent": "true"}).status is (
        DecisionStatus.NOT_ALLOWED
    )
    assert evaluate_condition(condition, {}).status is DecisionStatus.NOT_ALLOWED


def test_unknown_operator_returns_unknown_with_reason():
    result = evaluate_condition({"BinaryEquals": {"key": "value"}}, {"key": "value"})
    assert result.status is DecisionStatus.UNKNOWN
    assert "BinaryEquals" in result.reason


def test_invalid_bool_policy_value_returns_unknown():
    result = evaluate_condition({"Bool": {"aws:MultiFactorAuthPresent": "maybe"}}, {})
    assert result.status is DecisionStatus.UNKNOWN


def test_policy_variable_is_unknown_not_false():
    result = evaluate_condition(
        {"StringEquals": {"aws:PrincipalArn": "$" + "{aws:username}"}},
        {"aws:PrincipalArn": "arn:aws:iam::1:user/alice"},
    )
    assert result.status is DecisionStatus.UNKNOWN


def test_multivalued_request_key_requires_set_qualifier():
    result = evaluate_condition({"StringEquals": {"tags": ["prod"]}}, {"tags": ["prod", "dev"]})
    assert result.status is DecisionStatus.UNKNOWN


def test_posture_mode_records_unfixed_keys_but_request_mode_stays_exact():
    condition = {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
    assert evaluate_condition(condition, {}).status is DecisionStatus.NOT_ALLOWED
    result = evaluate_condition(condition, {}, mode=ConditionMode.POSTURE)
    assert result.status is DecisionStatus.ALLOW
    assert result.gated_by == (("IpAddress", "aws:SourceIp", "10.0.0.0/8"),)


def test_posture_mode_evaluates_explicitly_fixed_keys():
    condition = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    assert (
        evaluate_condition(
            condition,
            {"aws:MultiFactorAuthPresent": "false"},
            mode=ConditionMode.POSTURE,
        ).status
        is DecisionStatus.NOT_ALLOWED
    )
    assert (
        evaluate_condition(
            condition,
            {"aws:MultiFactorAuthPresent": "true"},
            mode=ConditionMode.POSTURE,
        ).status
        is DecisionStatus.ALLOW
    )


def test_numeric_less_than_rejects_equal_values():
    result = evaluate_condition({"NumericLessThan": {"age": "3"}}, {"age": 3})
    assert result.status is DecisionStatus.NOT_ALLOWED


def test_date_condition_accepts_datetime_context_values():
    value = datetime(2026, 1, 1, tzinfo=UTC)
    result = evaluate_condition(
        {"DateEquals": {"created": "2026-01-01T00:00:00Z"}}, {"created": value}
    )
    assert result.status is DecisionStatus.ALLOW


def test_mfa_only_condition_accepts_both_mfa_context_keys():
    condition = {
        "Bool": {"aws:MultiFactorAuthPresent": "true"},
        "NumericLessThan": {"aws:MultiFactorAuthAge": 3600},
    }
    assert is_mfa_only_condition(condition) is True


def test_concrete_restriction_rejects_organization_wildcard_before_path():
    gap = concrete_condition_restriction_gap("aws:PrincipalOrgPaths", "o-example?team/ou-123?*")
    assert gap is not None


def test_concrete_restriction_rejects_accountless_wildcard_arn():
    gap = concrete_condition_restriction_gap("aws:PrincipalArn", "arn:aws:iam:::*?")
    assert gap is not None


def test_string_equals_ignore_case_is_a_concrete_operator_form():
    assert concrete_condition_operator_gap("StringEqualsIgnoreCase", "aws:PrincipalArn") is None


def test_non_mapping_condition_has_no_concrete_restriction():
    assert has_concrete_condition_restriction(None, {"aws:principalarn"}) is False
