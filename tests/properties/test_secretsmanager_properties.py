"""Pure Secrets Manager resource-policy evaluator properties."""

from drystone.facts.iam.secretsmanager_policy import cross_account_access

ACCOUNT = "123456789012"
SECRET = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:synthetic-AbCdEf"
EXTERNAL = "arn:aws:iam::999999999999:role/External"


def policy(*statements):
    return {"Statement": list(statements)}


def allow(principal, action="secretsmanager:GetSecretValue", **fields):
    return {
        "Effect": "Allow",
        "Principal": principal,
        "Action": action,
        "Resource": SECRET,
        **fields,
    }


def test_named_external_secret_grant_is_reported_as_cross_account():
    assert (
        cross_account_access(policy(allow({"AWS": EXTERNAL})), SECRET, ACCOUNT, None)[0] == "FAIL"
    )


def test_same_account_and_absent_external_grants_pass():
    own_role = f"arn:aws:iam::{ACCOUNT}:role/Local"
    assert (
        cross_account_access(policy(allow({"AWS": own_role})), SECRET, ACCOUNT, None)[0] == "PASS"
    )
    assert (
        cross_account_access(
            policy(allow({"AWS": EXTERNAL}, Effect="Deny")), SECRET, ACCOUNT, None
        )[0]
        == "PASS"
    )


def test_conditional_external_grant_remains_manual():
    result, reason = cross_account_access(
        policy(
            allow(
                {"AWS": EXTERNAL}, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}}
            )
        ),
        SECRET,
        ACCOUNT,
        "o-example",
    )
    assert result == "MANUAL"
    assert "review" in reason


def test_wildcard_external_principal_shape_remains_manual():
    result, reason = cross_account_access(
        policy(allow({"AWS": "arn:aws:iam::*:role/*"})), SECRET, ACCOUNT, None
    )
    assert result == "MANUAL"
    assert "review" in reason
