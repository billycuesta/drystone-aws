import pytest

from drystone.facts.iam.broad_permissions import (
    broad_action_decisions,
    broad_action_report,
    wildcard_delete_report,
)


def _statement(resource: str, action: str = "iam:DeactivateMFADevice") -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    }


def test_partition_is_a_required_keyword_so_a_snapshot_cannot_default_to_aws():
    """A snapshot in aws-us-gov or aws-cn must never be judged with aws roots."""
    document = _statement("arn:aws-us-gov:iam::*:user/*")

    with pytest.raises(TypeError):
        broad_action_decisions(document, ("iam:DeactivateMFADevice",), account_id="123456789012")
    with pytest.raises(TypeError):
        broad_action_report(document, ("iam:DeactivateMFADevice",), account_id="123456789012")
    with pytest.raises(TypeError):
        wildcard_delete_report(document, account_id="123456789012")


def test_partition_of_the_snapshot_decides_which_arn_roots_are_broad():
    gov_resource_document = _statement("arn:aws-us-gov:iam::*:user/*")

    broad_in_gov, _, _ = broad_action_decisions(
        gov_resource_document,
        ("iam:DeactivateMFADevice",),
        account_id="123456789012",
        partition="aws-us-gov",
    )
    broad_in_commercial, _, _ = broad_action_decisions(
        gov_resource_document,
        ("iam:DeactivateMFADevice",),
        account_id="123456789012",
        partition="aws",
    )

    assert broad_in_gov == {"iam:DeactivateMFADevice"}
    assert broad_in_commercial == set()


def test_china_partition_resource_is_broad_in_its_own_partition():
    allowed, unknowns, _ = broad_action_decisions(
        _statement("arn:aws-cn:iam::*:user/*"),
        ("iam:DeactivateMFADevice",),
        account_id="123456789012",
        partition="aws-cn",
    )

    assert allowed == {"iam:DeactivateMFADevice"}
    assert unknowns == []


@pytest.mark.parametrize(
    "resource_pattern",
    [
        "arn:*",
        "arn:aws:*:*:*:*",
        "*:*",
        "arn:aws:iam::*:u*",
        "arn:aws:iam::123456789012:user*",
        "arn:aws:iam::123456789012:user/?*",
        "arn:aws:iam::123456789012:user/*/*",
        "arn:aws:iam::1*:user/*",
        "arn:aws:iam::12345678901?:user/*",
        "*",
        "arn:*:iam::*:*",
        "arn:aws:iam:*:*:*",
        "arn:aws:iam::123456789012:*/*",
        "arn:aws:iam::123456789012:mfa/*",
        "arn:aws:iam::123456789012:user/*q*",
        "arn:aws:iam::123456789012:user/*b*",
        "arn:aws:iam::123456789012:*/*x*",
        "arn:aws:iam::123456789012:user/*????????????????????????????????????????",
        "arn:aws:iam::123456789012:*${aws:username}*",
        "arn:aws:iam::123456789012:user/*${aws:username}",
    ],
)
def test_broad_permissions_classifies_glob_equivalent_broad_resources(resource_pattern):
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iam:DeactivateMFADevice",
                "Resource": resource_pattern,
            }
        ],
    }

    allowed, unknowns, _ = broad_action_decisions(
        document, ("iam:DeactivateMFADevice",), partition="aws", account_id="123456789012"
    )

    assert allowed == {"iam:DeactivateMFADevice"}
    assert unknowns == []


@pytest.mark.parametrize(
    "resource_pattern",
    [
        "arn:aws:iam::123456789012:user/team-a/*",
        "arn:aws:iam::123456789012:user/alice",
        "arn:aws:iam::123456789012:user/${aws:username}",
        "arn:aws:iam::123456789012:user/alice*",
        "arn:aws:iam::123456789012:user/${aws:username}*",
        "arn:aws:iam::999999999999:user/*",
        "arn:aws:iam::123456789012:user/[!z]*",
        "arn:aws:iam::123456789012:user/${*}",
    ],
)
def test_broad_permissions_keeps_narrow_resource_patterns_narrow(resource_pattern):
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iam:DeactivateMFADevice",
                "Resource": resource_pattern,
            }
        ],
    }

    allowed, unknowns, _ = broad_action_decisions(
        document, ("iam:DeactivateMFADevice",), partition="aws", account_id="123456789012"
    )

    assert allowed == set()
    assert unknowns == []


def test_notresource_excluding_all_users_keeps_allow_narrow():
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iam:DeactivateMFADevice",
                "NotResource": "arn:aws:iam::123456789012:user/*",
            }
        ],
    }

    allowed, unknowns, _ = broad_action_decisions(
        document, ("iam:DeactivateMFADevice",), partition="aws", account_id="123456789012"
    )

    assert allowed == set()
    assert unknowns == []


def test_notresource_excluding_only_team_path_remains_broad():
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iam:DeactivateMFADevice",
                "NotResource": "arn:aws:iam::123456789012:user/team-a/*",
            }
        ],
    }

    allowed, unknowns, _ = broad_action_decisions(
        document, ("iam:DeactivateMFADevice",), partition="aws", account_id="123456789012"
    )

    assert allowed == {"iam:DeactivateMFADevice"}
    assert unknowns == []


def _authorization_details(*policies: dict) -> dict:
    return {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [dict(policy) for policy in policies],
    }


def _customer_policy(name: str, *, arn: object = "unset") -> dict:
    policy = {
        "PolicyName": name,
        "DefaultVersionId": "v1",
        "PolicyVersionList": [
            {
                "VersionId": "v1",
                "IsDefaultVersion": True,
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": "iam:DeactivateMFADevice", "Resource": "*"}
                    ],
                },
            }
        ],
    }
    if arn != "unset":
        policy["Arn"] = arn
    return policy


def test_customer_policy_without_arn_still_gets_a_target() -> None:
    """PI-2: an unreadable identity is reported, never dropped.

    A customer-managed policy whose Arn is missing or not a string used to be
    skipped by customer_managed_policy_targets, so the check returned no result at
    all for it and a reader could not tell "clean" from "we never looked".
    """
    from drystone.facts.iam.broad_permissions import customer_managed_policy_targets

    targets = list(
        customer_managed_policy_targets(
            _authorization_details(
                _customer_policy("Readable", arn="arn:aws:iam::123456789012:policy/Readable"),
                _customer_policy("NoArn"),
            )
        )
    )

    assert [target.resource_arn for target in targets] == [
        "arn:aws:iam::123456789012:policy/Readable",
        None,
    ]
    assert targets[0].resource_id == "Readable"
    assert targets[1].resource_id == "NoArn-unidentified-policy-1"
    # The evaluator must not read the unreadable one as clean.
    allowed, unknowns, _ = broad_action_decisions(
        targets[1].document, ("iam:DeactivateMFADevice",), partition="aws"
    )
    assert allowed == set()
    assert unknowns


def test_customer_policy_with_a_non_string_arn_is_also_kept() -> None:
    from drystone.facts.iam.broad_permissions import customer_managed_policy_targets

    targets = list(
        customer_managed_policy_targets(
            _authorization_details(_customer_policy("OddArn", arn=12345))
        )
    )

    assert len(targets) == 1
    assert targets[0].resource_id == "OddArn-unidentified-policy-0"


def test_unidentified_customer_policies_keep_distinct_positional_ids() -> None:
    """Two nameless entries must not collide, or the whole check collapses."""
    from drystone.facts.iam.broad_permissions import customer_managed_policy_targets

    targets = list(
        customer_managed_policy_targets(
            _authorization_details({"NotAPolicyName": 1}, {"AlsoNot": 2})
        )
    )

    assert [target.resource_id for target in targets] == [
        "unidentified-policy-0",
        "unidentified-policy-1",
    ]


def test_aws_managed_customer_arn_is_still_skipped() -> None:
    from drystone.facts.iam.broad_permissions import customer_managed_policy_targets

    targets = list(
        customer_managed_policy_targets(
            _authorization_details(
                _customer_policy("ReadOnly", arn="arn:aws:iam::aws:policy/ReadOnly")
            )
        )
    )

    assert targets == []
