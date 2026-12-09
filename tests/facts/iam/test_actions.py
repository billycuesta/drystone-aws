import pytest

from drystone.facts.iam.actions import action_matches


@pytest.mark.parametrize(
    ("pattern", "action", "expected"),
    [
        ("iam:GetUser", "iam:GetUser", True),
        ("IAM:getuser", "iam:GetUser", True),
        ("iam:Get*", "iam:GetAccountSummary", True),
        ("iam:Pass?", "iam:PassR", True),
        ("iam:Get*", "sts:GetCallerIdentity", False),
        ("iam:Pass*", "iam:GetUser", False),
        ("*", "iam:GetUser", True),
        ("*:*", "access-analyzer:ListAnalyzers", True),
        ("*", "malformed", False),
        ("iam:Get*", "iam", False),
    ],
)
def test_action_matches(pattern, action, expected):
    assert action_matches(pattern, action) is expected
