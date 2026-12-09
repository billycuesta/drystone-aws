import pytest

from drystone.facts.iam.decision import Decision, DecisionStatus
from drystone.facts.iam.ecr_policy import (
    IdentityRestriction,
    classify_identity_restriction,
    has_verified_identity_restriction,
    parse_ecr_policy,
)
from drystone.facts.iam.policy import PolicyError


def test_concrete_principal_org_condition_is_verified():
    decision = Decision(
        DecisionStatus.ALLOW,
        gated_by=(("StringEquals", "aws:PrincipalOrgID", "o-example"),),
    )

    assert has_verified_identity_restriction(decision, own_org_id="o-example")


def test_any_non_identity_gate_prevents_verified_restriction_classification():
    decision = Decision(
        DecisionStatus.ALLOW,
        gated_by=(
            ("StringEquals", "aws:PrincipalOrgID", "o-example"),
            ("IpAddress", "aws:SourceIp", "198.51.100.0/24"),
        ),
    )

    assert not has_verified_identity_restriction(decision)


def test_wildcard_or_negated_identity_condition_is_not_verified():
    wildcard = Decision(
        DecisionStatus.ALLOW,
        gated_by=(("StringLike", "aws:PrincipalOrgID", "*"),),
    )
    negated = Decision(
        DecisionStatus.ALLOW,
        gated_by=(("StringNotEquals", "sts:ExternalId", "trusted"),),
    )

    assert not has_verified_identity_restriction(wildcard)
    assert not has_verified_identity_restriction(negated)


@pytest.mark.parametrize("spelling", ["AWS", "aws", "Aws", "aWs"])
def test_principal_type_keys_are_canonicalized_case_insensitively(spelling):
    policy = parse_ecr_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "ecr:BatchGetImage",
                "Resource": "*",
                "Principal": {spelling: "999999999999"},
            }
        }
    )

    assert policy["Statement"][0]["Principal"] == {"AWS": ["999999999999"]}


def test_principal_type_keys_differing_only_by_case_are_merged_for_both_selectors():
    policy = parse_ecr_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "ecr:BatchGetImage",
                "Resource": "*",
                "Principal": {
                    "AWS": ["111111111111"],
                    "aws": "222222222222",
                    "service": "x.amazonaws.com",
                },
            },
        }
    )
    deny = parse_ecr_policy(
        {
            "Statement": {
                "Effect": "Deny",
                "Action": "ecr:BatchGetImage",
                "Resource": "*",
                "NotPrincipal": {"aws": "333333333333"},
            }
        }
    )

    assert policy["Statement"][0]["Principal"] == {
        "AWS": ["111111111111", "222222222222"],
        "Service": ["x.amazonaws.com"],
    }
    assert deny["Statement"][0]["NotPrincipal"] == {"AWS": ["333333333333"]}


def test_unknown_principal_type_keys_are_preserved_and_malformed_policies_still_raise():
    policy = parse_ecr_policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": "ecr:BatchGetImage",
                "Resource": "*",
                "Principal": {"Mystery": "x"},
            }
        }
    )

    assert policy["Statement"][0]["Principal"] == {"Mystery": ["x"]}
    with pytest.raises(PolicyError):
        parse_ecr_policy({"Statement": []})


def _gated(*gates):
    return Decision(DecisionStatus.ALLOW, gated_by=tuple(gates))


ORG_EQUALS = ("StringEquals", "aws:PrincipalOrgID")


def test_org_condition_matching_own_organization_is_verified_for_wildcard_principal():
    decision = _gated((*ORG_EQUALS, "o-own"))

    assert (
        classify_identity_restriction(decision, wildcard_principal=True, own_org_id="o-own")
        is IdentityRestriction.VERIFIED
    )


def test_org_condition_for_another_organization_leaves_wildcard_grant_unrestricted():
    decision = _gated((*ORG_EQUALS, "o-foreign"))

    assert (
        classify_identity_restriction(decision, wildcard_principal=True, own_org_id="o-own")
        is IdentityRestriction.UNRESTRICTED
    )


def test_any_foreign_value_in_a_list_leaves_the_grant_unrestricted():
    decision = _gated((*ORG_EQUALS, ["o-own", "o-foreign"]))

    assert (
        classify_identity_restriction(decision, wildcard_principal=True, own_org_id="o-own")
        is IdentityRestriction.UNRESTRICTED
    )


def test_org_condition_cannot_be_judged_without_the_own_organization():
    decision = _gated((*ORG_EQUALS, "o-whatever"))

    assert (
        classify_identity_restriction(decision, wildcard_principal=True, own_org_id=None)
        is IdentityRestriction.ORG_UNKNOWN
    )


@pytest.mark.parametrize(
    "own_org_id, expected",
    [
        ("o-own", IdentityRestriction.UNVERIFIED),
        ("o-foreign", IdentityRestriction.UNRESTRICTED),
        (None, IdentityRestriction.UNRESTRICTED),
    ],
)
def test_org_condition_on_named_principal_is_manual_only_for_own_org(own_org_id, expected):
    decision = _gated((*ORG_EQUALS, "o-own"))

    assert (
        classify_identity_restriction(decision, wildcard_principal=False, own_org_id=own_org_id)
        is expected
    )


def test_external_id_is_not_an_identity_restriction_in_a_repository_policy():
    decision = _gated(("StringEquals", "sts:ExternalId", "partner-123"))

    for wildcard in (True, False):
        assert (
            classify_identity_restriction(decision, wildcard_principal=wildcard, own_org_id="o-own")
            is IdentityRestriction.UNVERIFIED
        )
    assert not has_verified_identity_restriction(decision, own_org_id="o-own")


def test_ungated_allow_is_unrestricted_and_other_gates_are_unverified():
    assert (
        classify_identity_restriction(
            Decision(DecisionStatus.ALLOW), wildcard_principal=True, own_org_id="o-own"
        )
        is IdentityRestriction.UNRESTRICTED
    )
    mixed = _gated((*ORG_EQUALS, "o-own"), ("IpAddress", "aws:SourceIp", "198.51.100.0/24"))
    assert (
        classify_identity_restriction(mixed, wildcard_principal=True, own_org_id="o-own")
        is IdentityRestriction.UNVERIFIED
    )
