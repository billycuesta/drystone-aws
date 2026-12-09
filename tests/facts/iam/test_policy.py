from urllib.parse import quote

import pytest

from drystone.facts.iam.policy import PolicyError, parse_policy


def test_parse_normalizes_dict_single_statement_and_scalar_fields():
    policy = parse_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "iam:GetUser",
                "Resource": "*",
                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            }
        }
    )
    assert policy["Statement"][0]["Action"] == ["iam:GetUser"]
    assert policy["Statement"][0]["Resource"] == ["*"]
    assert policy["Statement"][0]["Principal"]["AWS"] == ["arn:aws:iam::123456789012:root"]


def test_parse_accepts_json_and_url_encoded_gaad_document():
    document = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
        '"Action":["iam:Get*"],"Resource":"*"}]}'
    )
    assert parse_policy(document)["Statement"][0]["Action"] == ["iam:Get*"]
    assert parse_policy(quote(document)) == parse_policy(document)


@pytest.mark.parametrize("document", ["null", "%6E%75%6C%6C"], ids=["literal", "encoded"])
def test_json_null_is_rejected_as_a_non_object(document):
    with pytest.raises(PolicyError, match="^policy document must be a JSON object$"):
        parse_policy(document)


@pytest.mark.parametrize("document", ["{", "%7B"], ids=["literal", "encoded"])
def test_invalid_json_reports_the_decode_error(document):
    with pytest.raises(PolicyError, match=r"^invalid policy JSON: .*line 1 column 2"):
        parse_policy(document)


def test_principal_and_notprincipal_lists_are_treated_as_aws_principals():
    policy = parse_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": ["arn:aws:iam::123456789012:root"],
            }
        }
    )
    assert policy["Statement"][0]["Principal"]["AWS"] == ["arn:aws:iam::123456789012:root"]


def test_policy_from_frozen_evidence_accepts_tuple_lists():
    policy = parse_policy(
        {
            "Statement": (
                {
                    "Effect": "Allow",
                    "Action": ("iam:Get*",),
                    "Resource": ("*",),
                },
            )
        }
    )
    assert policy["Statement"][0]["Action"] == ["iam:Get*"]


@pytest.mark.parametrize(
    "document",
    [
        "",
        "{",
        "[]",
        {},
        {"Statement": []},
        {"Statement": "bad"},
        {"Statement": [{"Effect": "Maybe", "Action": "iam:*"}]},
        {"Statement": [{"Effect": "Allow", "Action": "iam:*", "NotAction": "iam:Get*"}]},
        {"Statement": [{"Effect": "Allow", "Action": ["iam:*", 3]}]},
        {
            "Statement": [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*", "NotResource": "x"}
            ]
        },
        {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Principal": 7}]},
        {
            "Statement": [
                {"Effect": "Allow", "Action": "iam:*", "Principal": ["arn:aws:iam::1:root", 7]}
            ]
        },
        {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Condition": []}]},
    ],
)
def test_malformed_policy_is_rejected_with_clear_error(document):
    with pytest.raises(PolicyError):
        parse_policy(document)
