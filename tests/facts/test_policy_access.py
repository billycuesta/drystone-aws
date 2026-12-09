import json
from collections import UserDict

import pytest

from drystone.facts.policy_access import document_access, statement_access

WILDCARD = {"Effect": "Allow", "Principal": "*", "Action": "*"}
RESTRICTED = WILDCARD | {"Action": "s3:GetObject"}


@pytest.mark.parametrize(
    "principal", ["*", {"AWS": "*"}, {"AWS": ["123456789012", "*"]}, ["123456789012", "*"]]
)
@pytest.mark.parametrize("action", ["*", "*:*", ["s3:GetObject", "*"], ["*:*", "s3:GetObject"]])
def test_wildcard_grant(principal, action):
    statement = WILDCARD | {"Principal": principal, "Action": action}
    assert statement_access(statement) == "yes"
    assert document_access(UserDict(Statement=statement)) == "yes"
    assert document_access(json.dumps({"Statement": [statement]})) == "yes"


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        (RESTRICTED, "no"),
        (WILDCARD | {"Action": "s3:*"}, "no"),
        (WILDCARD | {"Principal": {"Service": "lambda.amazonaws.com"}}, "no"),
        (WILDCARD | {"Principal": {"AWS": ["123456789012"]}}, "no"),
        (WILDCARD | {"Effect": "Deny"}, "no"),
        (WILDCARD | {"Condition": {"Bool": {"aws:SecureTransport": "true"}}}, "no"),
        (WILDCARD | {"Condition": {}}, "yes"),
        ({"Effect": "Allow", "Principal": "*", "NotAction": "s3:GetObject"}, "unknown"),
        ({"Effect": "Allow", "NotPrincipal": {"AWS": "123456789012"}, "Action": "*"}, "unknown"),
        (WILDCARD | {"NotAction": "s3:GetObject", "Condition": {"Bool": {}}}, "unknown"),
        (WILDCARD | {"Action": ["*", 1]}, "unknown"),
        (WILDCARD | {"Action": []}, "unknown"),
        (WILDCARD | {"Principal": {"AWS": ["*", None]}}, "unknown"),
        (WILDCARD | {"Principal": {"AWS": "*", "Service": {}}}, "unknown"),
        (WILDCARD | {"Principal": {}}, "unknown"),
        (WILDCARD | {"Principal": {"Other": "*"}}, "unknown"),
        (WILDCARD | {"Condition": None}, "unknown"),
        ({"Effect": "Allow", "Principal": "*"}, "unknown"),
        ({"Effect": "Allow", "Action": "*"}, "unknown"),
        ({"Principal": "*", "Action": "*"}, "unknown"),
        (WILDCARD | {"Effect": "Audit"}, "unknown"),
        ("Allow", "unknown"),
    ],
)
def test_statement_verdicts(statement, expected):
    assert statement_access(statement) == expected
    assert document_access({"Statement": [statement]}) == expected


def test_document_aggregation():
    deny = WILDCARD | {"Effect": "Deny"}
    assert document_access({"Statement": (deny, RESTRICTED)}) == "no"
    assert document_access({"Statement": [RESTRICTED, None, deny]}) == "unknown"
    assert document_access({"Statement": [None, deny, WILDCARD]}) == "yes"
    assert document_access({"Statement": [WILDCARD, deny, None]}) == "yes"


@pytest.mark.parametrize(
    "document",
    [
        {},
        None,
        "",
        "not JSON",
        "null",
        "[]",
        '{"Statement": null}',
        {"Statement": "Allow"},
        {"Statement": []},
        "[" * 10_000 + "]" * 10_000,
        '{"Statement": ' + "9" * 10_000 + "}",
        '{"Statement": {"Effect": "Allow", "Principal": "*", "Action": "*"}, "Version": NaN}',
        '{"Statement": {"Effect": "Deny", "Effect": "Allow", "Principal": "*", "Action": "*"}}',
    ],
)
def test_malformed_documents(document):
    assert document_access(document) == "unknown"


def test_cyclic_statement_list_is_unknown():
    statements = []
    statements.append(statements)
    assert document_access({"Statement": statements}) == "unknown"


def test_unreadable_mapping_is_unknown_without_hiding_another_grant():
    class Unreadable(UserDict):
        def __getitem__(self, key):
            raise RuntimeError("could not read policy data")

    unreadable = Unreadable()
    assert statement_access(unreadable) == "unknown"
    assert document_access(unreadable) == "unknown"
    assert document_access({"Statement": [unreadable, WILDCARD]}) == "yes"
