from drystone.facts.iam.admin import is_full_admin
from drystone.facts.iam.decision import DecisionStatus


def test_detects_full_admin_allow():
    assert (
        is_full_admin([{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}]).status
        is DecisionStatus.ALLOW
    )


def test_narrow_explicit_deny_does_not_neutralize_full_admin():
    policies = [
        {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}},
        {"Statement": {"Effect": "Deny", "Action": "iam:GetUser", "Resource": "*"}},
    ]
    assert is_full_admin(policies).status is DecisionStatus.ALLOW


def test_full_explicit_deny_neutralizes_full_admin():
    policies = [
        {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}},
        {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}},
    ]
    assert is_full_admin(policies).status is DecisionStatus.DENY


def test_conditions_are_evaluated_and_unknown_is_preserved():
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": "*:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }
    }
    report = is_full_admin([policy], {})
    assert report.status is DecisionStatus.ALLOW
    assert report.admin_only_with_mfa
    assert not report.admin_without_mfa
    assert (
        is_full_admin([policy], {"aws:MultiFactorAuthPresent": "true"}).status
        is DecisionStatus.ALLOW
    )
    policy["Statement"]["Condition"] = {"UnknownOperator": {"x": "y"}}
    assert is_full_admin([policy]).status is DecisionStatus.UNKNOWN


def test_ip_condition_counts_as_admin_and_is_reported_as_a_gate():
    policy = {
        "Statement": {
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*",
            "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
        }
    }
    report = is_full_admin([policy])
    assert report.status is DecisionStatus.ALLOW
    assert report.admin_without_mfa
    assert ("IpAddress", "aws:SourceIp", "10.0.0.0/8") in report.gated_by


def test_notaction_allow_is_not_claimed_as_full_admin():
    policy = {
        "Statement": {
            "Effect": "Allow",
            "NotAction": "iam:DeleteUser",
            "Resource": "*",
        }
    }
    assert is_full_admin([policy]).status is DecisionStatus.NOT_ALLOWED
