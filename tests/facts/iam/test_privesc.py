import pytest

from drystone.facts.iam.privesc import (
    PRIVILEGE_ESCALATION_COMBINATIONS,
    find_privilege_escalation,
)


@pytest.mark.parametrize(
    ("name", "required_actions"),
    PRIVILEGE_ESCALATION_COMBINATIONS.items(),
)
def test_every_ported_prowler_combination_is_detected(name, required_actions):
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": sorted(required_actions),
            "Resource": "*",
        }
    }
    report = find_privilege_escalation([policy])
    assert name in report.exploitable_without_mfa


def test_mfa_condition_moves_combo_to_only_with_mfa():
    actions = sorted(PRIVILEGE_ESCALATION_COMBINATIONS["CreatePolicyVersion"])
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": actions,
            "Resource": "*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }
    }
    report = find_privilege_escalation([policy])
    assert "CreatePolicyVersion" not in report.exploitable_without_mfa
    assert "CreatePolicyVersion" in report.only_with_mfa


def test_mfa_age_condition_passes_only_with_recent_mfa():
    action = next(iter(PRIVILEGE_ESCALATION_COMBINATIONS["CreatePolicyVersion"]))
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": action,
            "Resource": "*",
            "Condition": {"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}},
        }
    }
    report = find_privilege_escalation([policy])
    assert "CreatePolicyVersion" in report.only_with_mfa


def test_ip_condition_does_not_make_privesc_disappear():
    action = next(iter(PRIVILEGE_ESCALATION_COMBINATIONS["CreatePolicyVersion"]))
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": action,
            "Resource": "*",
            "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
        }
    }
    report = find_privilege_escalation([policy])
    assert "CreatePolicyVersion" in report.exploitable_without_mfa
    assert ("IpAddress", "aws:SourceIp", "10.0.0.0/8") in report.gated_by["CreatePolicyVersion"]


def test_unknown_condition_is_not_silently_treated_as_safe():
    action = next(iter(PRIVILEGE_ESCALATION_COMBINATIONS["CreatePolicyVersion"]))
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": action,
            "Resource": "*",
            "Condition": {"UnsupportedOperator": {"key": "value"}},
        }
    }
    report = find_privilege_escalation([policy])
    assert report.unknown["CreatePolicyVersion"]
    assert "CreatePolicyVersion" not in report.exploitable_without_mfa


def test_concrete_resource_still_matches_escalation():
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": "iam:CreatePolicyVersion",
            "Resource": "arn:aws:iam::123456789012:policy/Scoped",
        }
    }
    assert "CreatePolicyVersion" in find_privilege_escalation([policy]).matched


def test_narrow_deny_does_not_cancel_escalation():
    policy = {
        "Statement": [
            {"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "iam:CreatePolicyVersion",
                "Resource": "arn:aws:iam::123456789012:policy/Scoped",
            },
        ]
    }
    assert "CreatePolicyVersion" in find_privilege_escalation([policy]).matched


def test_partial_wildcard_deny_does_not_cancel_escalation():
    policy = {
        "Statement": [
            {"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "iam:CreatePolicyVersion",
                "Resource": "arn:aws:iam::123456789012:policy/team-*",
            },
        ]
    }
    assert "CreatePolicyVersion" in find_privilege_escalation([policy]).matched


def test_notresource_deny_does_not_cancel_escalation():
    policy = {
        "Statement": [
            {"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"},
            {
                "Effect": "Deny",
                "Action": "iam:CreatePolicyVersion",
                "NotResource": "arn:aws:iam::123456789012:policy/Sandbox",
            },
        ]
    }
    assert "CreatePolicyVersion" in find_privilege_escalation([policy]).matched


def test_explicit_deny_removes_combo():
    action = next(iter(PRIVILEGE_ESCALATION_COMBINATIONS["CreatePolicyVersion"]))
    policies = [
        {"Statement": {"Effect": "Allow", "Action": action, "Resource": "*"}},
        {"Statement": {"Effect": "Deny", "Action": action, "Resource": "*"}},
    ]
    assert "CreatePolicyVersion" not in find_privilege_escalation(policies).exploitable_without_mfa
