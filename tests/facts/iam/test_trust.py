import pytest

from drystone.facts.iam.trust import (
    Principal,
    cross_account_principals,
    extract_principals,
    has_cross_account_principal,
    is_publicly_assumable,
)


def test_extracts_principal_kinds_and_wildcards():
    trust = {
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {
                "AWS": [
                    "arn:aws:iam::123456789012:root",
                    "arn:aws:iam::210987654321:role/External",
                ],
                "Service": "lambda.amazonaws.com",
                "Federated": "token.actions.githubusercontent.com",
                "CanonicalUser": "canonical-id",
            },
        }
    }
    found = extract_principals(trust)
    assert Principal("AWS", "arn:aws:iam::123456789012:root") in found
    assert Principal("Federated", "token.actions.githubusercontent.com") in found
    assert Principal("Service", "lambda.amazonaws.com") in found
    assert Principal("CanonicalUser", "canonical-id") in found
    assert has_cross_account_principal(trust, "123456789012")
    assert cross_account_principals(trust, "123456789012") == (
        Principal("AWS", "arn:aws:iam::210987654321:role/External"),
    )


def test_extracts_root_account_arn_and_public_star():
    trust = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            },
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": "*",
            },
        ]
    }
    assert Principal("AWS", "*") in extract_principals(trust)
    assert is_publicly_assumable(trust)
    assert has_cross_account_principal(trust, "123456789012")


def test_public_wildcard_with_org_or_external_id_restriction_is_not_public():
    for condition in (
        {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
        {"StringEquals": {"sts:ExternalId": "customer-123"}},
        {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::trusted-*"}},
    ):
        trust = {
            "Statement": {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": "*",
                "Condition": condition,
            }
        }
        assert not is_publicly_assumable(trust)


def test_unsupported_condition_fails_toward_public():
    trust = {
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": "*",
            "Condition": {"UnknownOperator": {"key": "value"}},
        }
    }
    assert is_publicly_assumable(trust)


@pytest.mark.parametrize(
    "condition",
    [
        {"StringLike": {"aws:PrincipalOrgID": "*"}},
        {"StringLike": {"aws:PrincipalOrgID": "o-*"}},
        {"StringLike": {"aws:SourceAccount": "*"}},
        {"StringLike": {"aws:SourceAccount": "????????????"}},
        {"ArnLike": {"aws:SourceArn": "arn:aws:iam::*:*"}},
        {"StringNotEquals": {"aws:PrincipalOrgID": "o-example"}},
        {"StringNotLike": {"aws:SourceAccount": "123456789012"}},
        {"ArnNotEquals": {"aws:SourceArn": "arn:aws:iam::123456789012:root"}},
        {"ArnNotLike": {"aws:SourceArn": "arn:aws:iam::123456789012:role/*"}},
    ],
)
def test_non_concrete_or_negated_conditions_do_not_scope_public_principal(condition):
    trust = {
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": "*",
            "Condition": condition,
        }
    }
    assert is_publicly_assumable(trust)
