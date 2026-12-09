"""Property tests for ECR policy verdict invariants over synthetic documents."""

from hypothesis import given, settings
from hypothesis import strategies as st

from drystone.facts.iam.ecr_policy import parse_ecr_policy
from drystone.facts.iam.policy import PolicyError

ACTION = st.sampled_from(["ecr:PutImage", "ecr:BatchDeleteImage", "ecr:BatchGetImage"])
PRINCIPAL = st.sampled_from(
    ["*", "arn:aws:iam::999999999999:root", "arn:aws:iam::123456789012:root"]
)
STATEMENT = st.fixed_dictionaries(
    {
        "Effect": st.sampled_from(["Allow", "Deny"]),
        "Action": ACTION,
        "Principal": st.fixed_dictionaries({"AWS": PRINCIPAL}),
        "Resource": st.just("*"),
    }
)
DOCUMENTS = st.dictionaries(
    st.text(max_size=12),
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=20),
        lambda children: (
            st.lists(children, max_size=4)
            | st.dictionaries(st.text(max_size=8), children, max_size=4)
        ),
        max_leaves=12,
    ),
    max_size=5,
)


def parse(document):
    try:
        return parse_ecr_policy(document)
    except (PolicyError, TypeError, ValueError):
        return None


@settings(derandomize=True, max_examples=75)
@given(st.lists(STATEMENT, max_size=8))
def test_ecr_policy_parse_is_order_independent(statements):
    original = {"Version": "2012-10-17", "Statement": statements}
    reversed_doc = {"Version": "2012-10-17", "Statement": list(reversed(statements))}
    first, second = parse(original), parse(reversed_doc)
    assert (first is None) == (second is None)
    if first is not None:
        assert sorted(map(repr, first["Statement"])) == sorted(map(repr, second["Statement"]))


@settings(derandomize=True, max_examples=100)
@given(DOCUMENTS)
def test_ecr_policy_parser_never_raises_on_arbitrary_json(document):
    parse(document)


@settings(derandomize=True, max_examples=60)
@given(STATEMENT, st.sampled_from(["AWS", "aws", "Aws", "aWS"]))
def test_principal_key_casing_is_normalized_by_parser(statement, spelling):
    changed = dict(statement)
    changed["Principal"] = {spelling: statement["Principal"]["AWS"]}
    parsed = parse({"Version": "2012-10-17", "Statement": [changed]})
    assert parsed is not None
    expected = statement["Principal"]["AWS"]
    expected = [expected] if isinstance(expected, str) else expected
    assert parsed["Statement"][0]["Principal"]["AWS"] == expected
