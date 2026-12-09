from hypothesis import given
from hypothesis import strategies as st

from drystone.facts import policy_access
from tests.facts.test_policy_public import GRANT


@given(action=st.one_of(st.text(min_size=1), st.lists(st.text(min_size=1), min_size=1)))
def test_any_well_formed_action_can_be_public(action):
    assert policy_access.statement_public({**GRANT, "Action": action}) == "yes"


@given(condition=st.dictionaries(st.text(), st.dictionaries(st.text(), st.text())))
def test_adding_a_condition_makes_the_public_grant_unknown(condition):
    assert policy_access.statement_public({**GRANT, "Condition": condition}) == "unknown"


@given(field=st.sampled_from(["Effect", "Principal", "Action"]))
def test_missing_required_statement_members_are_unknown(field):
    statement = {key: value for key, value in GRANT.items() if key != field}
    assert policy_access.document_public({"Statement": statement}) == "unknown"
