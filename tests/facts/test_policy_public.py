import json

import pytest

from drystone.facts import policy_access

GRANT = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
DENY = {**GRANT, "Effect": "Deny"}
CONDITION = {"StringEquals": {"aws:PrincipalOrgId": "o-example"}}


@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, ["123456789012", "*"], {"AWS": ["*"]}])
def test_scoped_actions_can_be_public(principal):
    statement = {**GRANT, "Principal": principal}
    assert policy_access.statement_public(statement) == "yes"
    assert policy_access.statement_access(statement) == "no"


@pytest.mark.parametrize("conditioned", [False, True])
@pytest.mark.parametrize("principal", ["*", {"Service": "cloudtrail.amazonaws.com"}])
def test_condition_only_affects_wildcard_allows(principal, conditioned):
    statement = {**GRANT, "Principal": principal}
    if conditioned:
        statement["Condition"] = CONDITION
    expected = "unknown" if conditioned else "yes"
    if principal != "*":
        expected = "no"
    assert policy_access.statement_public(statement) == expected
    assert policy_access.document_public_evidence({"Statement": statement}) == (
        expected,
        principal != "*",
    )


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        ({**GRANT, "Condition": CONDITION}, "unknown"),
        ({**GRANT, "Condition": {}}, "unknown"),
        ({**GRANT, "Condition": None}, "unknown"),
        ({**GRANT, "Principal": {"AWS": "123456789012"}}, "no"),
        ({**GRANT, "NotPrincipal": "*"}, "unknown"),
        ({**GRANT, "NotAction": "s3:GetObject"}, "unknown"),
        ({**GRANT, "Principal": ["*", 1]}, "unknown"),
        ({**GRANT, "Action": []}, "unknown"),
        ({"Effect": "Allow", "Principal": "*"}, "unknown"),
        (DENY, "no"),
        (None, "unknown"),
    ],
)
def test_statement_public(statement, expected):
    assert policy_access.statement_public(statement) == expected


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        ([DENY, {**GRANT, "Condition": CONDITION}, GRANT], "yes"),
        ([DENY, {**GRANT, "Condition": CONDITION}], "unknown"),
        ([DENY, {**GRANT, "Principal": "123456789012"}], "no"),
        ([DENY], "no"),
        ([], "unknown"),
    ],
)
def test_document_public_precedence(statements, expected):
    assert policy_access.document_public(json.dumps({"Statement": statements})) == expected


def test_duplicate_document_keys_are_unknown():
    duplicate = '{"Statement": {"Effect":"Allow", "Principal":"*", "Action":"read", "Action":"*"}}'
    assert policy_access.document_public(duplicate) == "unknown"
