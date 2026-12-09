import json

from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.policy_access import document_access, statement_access

PRINCIPALS = st.sampled_from(("*", {"AWS": "*"}, {"AWS": ["123456789012", "*"]}, ["*"]))
ACTIONS = st.sampled_from(("*", "*:*", ["*"], ["s3:GetObject", "*:*"]))
JSON_SCALARS = st.none() | st.booleans() | st.integers() | st.text()
JSON_VALUES = st.recursive(
    JSON_SCALARS, lambda values: st.lists(values) | st.dictionaries(st.text(), values)
)
NON_STRINGS = st.none() | st.booleans() | st.integers() | st.dictionaries(st.text(), JSON_VALUES)
NON_MAPPINGS = JSON_SCALARS | st.lists(JSON_VALUES)
WILDCARD = {"Effect": "Allow", "Principal": "*", "Action": "*"}


@given(
    principal=PRINCIPALS,
    action=ACTIONS,
    value=st.text(),
)
def test_adding_a_condition_to_the_only_wildcard_grant_never_yields_yes(principal, action, value):
    statement = {"Effect": "Allow", "Principal": principal, "Action": action}
    assert document_access({"Statement": [statement]}) == "yes"
    conditioned = statement | {"Condition": {"StringEquals": {"aws:PrincipalOrgID": value}}}
    assert document_access({"Statement": [conditioned]}) == "no"


@given(
    actions=st.lists(st.sampled_from(("s3:GetObject", "s3:*", "ecr:*")), min_size=1, max_size=5),
    principal=PRINCIPALS,
    action=ACTIONS,
)
def test_adding_a_deny_never_turns_no_into_yes(actions, principal, action):
    statements = [WILDCARD | {"Action": action} for action in actions]
    assert document_access({"Statement": statements}) == "no"
    deny = {"Effect": "Deny", "Principal": principal, "Action": action}
    assert document_access({"Statement": [*statements, deny]}) == "no"


@given(value=NON_STRINGS, non_statement=NON_MAPPINGS)
def test_malformed_shapes_give_unknown_never_no(value, non_statement):
    restricted = WILDCARD | {"Action": "s3:GetObject"}
    for malformed in (
        non_statement,
        WILDCARD | {"Action": value},
        WILDCARD | {"Action": ["*", value]},
        restricted | {"Principal": {"AWS": ["*", value]}},
    ):
        assert statement_access(malformed) == "unknown"
        assert document_access({"Statement": [restricted, malformed]}) == "unknown"
        assert document_access(json.dumps({"Statement": [malformed]})) == "unknown"
