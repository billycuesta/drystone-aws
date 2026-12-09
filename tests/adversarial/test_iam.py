"""Adversarial IAM regression cases, from the orchestrator's validation probes.

Each table is a section of the closing verification for the IAM skill: the probe
that was run by hand while validating a check now runs in CI. An expectation that
current code cannot meet is kept as ``xfail(strict=True)`` with a ``REV-IAM
finding:`` reason, so the gap stays visible instead of being silently agreed to.
"""

from collections.abc import Mapping
from typing import Any

import pytest

from drystone.facts.iam.admin import is_full_admin
from drystone.facts.iam.assume_graph import (
    AssumeNode,
    EdgeBasis,
    IdentityState,
    analyze_trust,
    build_edges,
    identity_assume_state,
)
from drystone.facts.iam.broad_permissions import broad_action_decisions, wildcard_delete_report
from drystone.facts.iam.conditions import ConditionMode, evaluate_condition
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.privesc import find_privilege_escalation
from drystone.facts.iam.trust import is_publicly_assumable
from tests.adversarial.conftest import (
    allow,
    deny,
    doc,
)

ACCOUNT = "123456789012"


# ---------------------------------------------------------------------------
# A. GitHub OIDC subject patterns
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# B. AdministratorAccess privilege
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# C. Public trust policies
# ---------------------------------------------------------------------------


def test_public_wildcard_principal_fails():
    trust = doc({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "*"}})

    assert is_publicly_assumable(trust) is True


# ---------------------------------------------------------------------------
# D. Cross-service confused deputy: service trust ec2.amazonaws.com
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# E. Cross-account trust and sts:ExternalId
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# F. lib/privesc.find_privilege_escalation
# ---------------------------------------------------------------------------

MFA_POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/team-policy"
CREATE_POLICY_VERSION = "iam:CreatePolicyVersion"
CREATE_POLICY_VERSION_COMBO = "CreatePolicyVersion"


def matched(*statements: Mapping[str, Any]) -> tuple[str, ...]:
    return find_privilege_escalation([doc(*statements)]).matched


PRIVESC_FINDING = {
    "allow_on_concrete_arn": [allow(CREATE_POLICY_VERSION, MFA_POLICY_ARN)],
    "deny_same_concrete_arn": [
        allow(CREATE_POLICY_VERSION, "*"),
        deny(CREATE_POLICY_VERSION, MFA_POLICY_ARN),
    ],
    "deny_team_prefix": [
        allow(CREATE_POLICY_VERSION, "*"),
        deny(CREATE_POLICY_VERSION, f"arn:aws:iam::{ACCOUNT}:policy/team-*"),
    ],
    "deny_with_notresource": [
        allow(CREATE_POLICY_VERSION, "*"),
        {"Effect": "Deny", "Action": CREATE_POLICY_VERSION, "NotResource": MFA_POLICY_ARN},
    ],
    "conditional_deny_all": [
        allow(CREATE_POLICY_VERSION, "*"),
        deny(
            CREATE_POLICY_VERSION, "*", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}
        ),
    ],
    "iam_star": [allow("iam:*", "*")],
    "not_action_s3": [{"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}],
}


@pytest.mark.parametrize(
    ("name", "statements"), list(PRIVESC_FINDING.items()), ids=list(PRIVESC_FINDING)
)
def test_privilege_escalation_keeps_the_finding(name: str, statements: list[dict[str, Any]]):
    assert CREATE_POLICY_VERSION_COMBO in matched(*statements)


def test_privilege_escalation_pass_role_and_run_instances_in_separate_statements():
    found = matched(
        allow("iam:PassRole", "*"),
        allow("ec2:RunInstances", "*"),
    )

    assert "PassRole+EC2" in found


@pytest.mark.parametrize(
    ("name", "statements"),
    {
        "unconditional_deny_all": [
            allow(CREATE_POLICY_VERSION, "*"),
            deny(CREATE_POLICY_VERSION, "*"),
        ],
        "deny_star_and_concrete_arn": [
            allow(CREATE_POLICY_VERSION, "*"),
            deny(CREATE_POLICY_VERSION, ["*", MFA_POLICY_ARN]),
        ],
    }.items(),
    ids=["unconditional_deny_all", "deny_star_and_concrete_arn"],
)
def test_privilege_escalation_unconditional_deny_clears_the_finding(
    name: str, statements: list[dict[str, Any]]
):
    assert matched(*statements) == ()


# ---------------------------------------------------------------------------
# G. lib/broad_permissions.broad_action_decisions
# ---------------------------------------------------------------------------

MFA_ACTION = "iam:DeactivateMFADevice"
IAM_ARN_PREFIX = f"arn:aws:iam::{ACCOUNT}"
USER_PREFIX = f"{IAM_ARN_PREFIX}:user"

BROAD_RESOURCES = [
    "*",
    "arn:*",
    "arn:aws:*:*:*:*",
    "*:*",
    "arn:*:iam::*:*",
    "arn:aws:iam:*:*:*",
    "arn:aws:iam::*:u*",
    f"{IAM_ARN_PREFIX}:user*",
    f"{USER_PREFIX}/?*",
    f"{USER_PREFIX}/*/*",
    "arn:aws:iam::1*:user/*",
    "arn:aws:iam::12345678901?:user/*",
    f"{IAM_ARN_PREFIX}:*/*",
    f"{IAM_ARN_PREFIX}:mfa/*",
    f"{IAM_ARN_PREFIX}:*",
    "arn:aws:iam::*:user/*",
    f"{USER_PREFIX}/*q*",
    f"{USER_PREFIX}/*b*",
    f"{IAM_ARN_PREFIX}:*/*x*",
    f"{USER_PREFIX}/" + "?" * 40,
    f"{IAM_ARN_PREFIX}:*${{aws:username}}*",
    f"{USER_PREFIX}/*${{aws:username}}",
]

NARROW_RESOURCES = [
    f"{USER_PREFIX}/team-a/*",
    f"{USER_PREFIX}/alice",
    f"{USER_PREFIX}/${{aws:username}}",
    f"{USER_PREFIX}/${{aws:username}}*",
    "arn:aws:iam::999999999999:user/*",
    "ARN:AWS:IAM::*:USER/*",
    "arn:aws:s3:::*",
    f"{USER_PREFIX}/",
    f"{USER_PREFIX}/[!z]*",
    f"{USER_PREFIX}/alice*",
    f"{USER_PREFIX}/${{*}}",
    "arn:aws-us-gov:iam::*:user/*",
]


def broad_resource(resource: str, *, partition: str = "aws") -> set[str]:
    return broad_document(doc(allow(MFA_ACTION, resource)), partition=partition)


def broad_document(document: Mapping[str, Any], *, partition: str = "aws") -> set[str]:
    allowed, _, _ = broad_action_decisions(
        document, (MFA_ACTION,), partition=partition, account_id=ACCOUNT
    )
    return allowed


@pytest.mark.parametrize("resource", BROAD_RESOURCES)
def test_broad_resource_patterns_are_broad(resource: str):
    assert MFA_ACTION in broad_resource(resource)


@pytest.mark.parametrize("resource", NARROW_RESOURCES)
def test_narrow_resource_patterns_are_not_broad(resource: str):
    assert broad_resource(resource) == set()


def test_govcloud_resource_is_broad_only_in_its_own_partition():
    gov = "arn:aws-us-gov:iam::*:user/*"

    assert broad_resource(gov) == set()
    assert MFA_ACTION in broad_resource(gov, partition="aws-us-gov")


def test_partition_is_a_required_keyword():
    with pytest.raises(TypeError):
        broad_action_decisions(doc(allow(MFA_ACTION, "*")), (MFA_ACTION,), account_id=ACCOUNT)


POLICY_LEVEL_BROAD = {
    "mfa_gated_allow_star": (
        doc(allow(MFA_ACTION, "*", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})),
        True,
    ),
    "deny_notresource_user_sandbox": (
        doc(allow(MFA_ACTION, "*"), deny(MFA_ACTION, not_resource=f"{USER_PREFIX}/sandbox")),
        True,
    ),
    "deny_unconditional_star": (doc(allow(MFA_ACTION, "*"), deny(MFA_ACTION, "*")), False),
    "deny_narrow_team_prefix": (
        doc(allow(MFA_ACTION, "*"), deny(MFA_ACTION, f"{USER_PREFIX}/team-*")),
        True,
    ),
    "conditional_deny_star": (
        doc(
            allow(MFA_ACTION, "*"),
            deny(MFA_ACTION, "*", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
        ),
        True,
    ),
    "not_action_s3": (doc({"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}), True),
}


@pytest.mark.parametrize(
    "document,expect_finding", POLICY_LEVEL_BROAD.values(), ids=list(POLICY_LEVEL_BROAD)
)
def test_policy_level_broad_document_cases(document: dict[str, Any], expect_finding: bool):
    assert (MFA_ACTION in broad_document(document)) is expect_finding


def test_mfa_gated_allow_keeps_its_condition_gate():
    document = doc(
        allow(MFA_ACTION, "*", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})
    )

    allowed, unknowns, gates = broad_action_decisions(
        document, (MFA_ACTION,), partition="aws", account_id=ACCOUNT
    )

    assert MFA_ACTION in allowed
    assert gates, "an MFA-gated grant must keep its gate annotation"


@pytest.mark.parametrize(
    ("not_resources", "expected"),
    [
        ([f"{USER_PREFIX}/*", f"{IAM_ARN_PREFIX}:mfa/*"], False),
        ([f"{USER_PREFIX}/team-a/*"], True),
        (["*"], False),
    ],
    ids=["notresource_users_and_mfa", "notresource_team_a", "notresource_star"],
)
def test_notresource_on_allow_statement(not_resources: list[str], expected: bool):
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": MFA_ACTION, "NotResource": not_resources}],
    }

    assert (MFA_ACTION in broad_document(document)) is expected


# ---------------------------------------------------------------------------
# H. lib/broad_permissions.wildcard_delete_report (IAM-038)
# ---------------------------------------------------------------------------

DELETE_ALLOWED = [
    ("delete_star_resource_star", allow("iam:Delete*", "*")),
    ("iam_star", allow("iam:*", "*")),
    ("all_star", allow("*", "*")),
    ("delete_user_prefix", allow("iam:DeleteUser*", "*")),
    ("delete_star_account_resources", allow("iam:Delete*", f"{IAM_ARN_PREFIX}:*")),
    ("delete_star_arn_star", allow("iam:Delete*", "arn:*")),
    ("delete_star_user_q", allow("iam:Delete*", f"{USER_PREFIX}/*q*")),
    ("not_action_s3", {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}),
]

DELETE_NOT_ALLOWED = [
    ("single_delete_action", allow("iam:DeleteUser", "*")),
    ("delete_star_one_user", allow("iam:Delete*", f"{USER_PREFIX}/alice")),
    ("delete_star_team_prefix", allow("iam:Delete*", f"{USER_PREFIX}/team-a/*")),
    (
        "delete_star_denied",
        deny("iam:Delete*", "*"),
    ),
]


@pytest.mark.parametrize(
    ("name", "statement"), DELETE_ALLOWED, ids=[name for name, _ in DELETE_ALLOWED]
)
def test_wildcard_delete_allowed(name: str, statement: dict[str, Any]):
    statements = (
        [statement] if name != "delete_star_denied" else [allow("iam:Delete*", "*"), statement]
    )

    report = wildcard_delete_report(doc(*statements), partition="aws", account_id=ACCOUNT)

    assert len(report.allowed) >= 2, f"{name} must expand to two or more IAM Delete actions"


@pytest.mark.parametrize(
    ("name", "statement"), DELETE_NOT_ALLOWED, ids=[name for name, _ in DELETE_NOT_ALLOWED]
)
def test_wildcard_delete_not_allowed(name: str, statement: dict[str, Any]):
    statements = (
        [statement] if name != "delete_star_denied" else [allow("iam:Delete*", "*"), statement]
    )

    report = wildcard_delete_report(doc(*statements), partition="aws", account_id=ACCOUNT)

    assert report.allowed == frozenset()


# ---------------------------------------------------------------------------
# I. Assume-role chain privilege escalation
# ---------------------------------------------------------------------------

ROOT_PRINCIPAL = f"arn:aws:iam::{ACCOUNT}:root"
ADMIN_ARN = f"arn:aws:iam::{ACCOUNT}:role/Admin"
ALICE_ARN = f"arn:aws:iam::{ACCOUNT}:user/alice"


def trust_principals(
    principal: Any, *, action: str = "sts:AssumeRole", condition: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Allow", "Action": action, "Principal": principal}
    if condition is not None:
        statement["Condition"] = condition
    return doc(statement)


# ---------------------------------------------------------------------------
# J. REV-IAM finding C4: users and roles are separate namespaces
# ---------------------------------------------------------------------------

# A user and a role may share a name. Filtering chain sources by bare name let
# one identity's privilege hide another identity's path, so both directions are
# pinned here.


# ---------------------------------------------------------------------------
# K. REV-IAM finding W4: one malformed entity must not abort the whole check
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# L. REV-IAM finding W5: CloudTrail coverage is decided by selector content
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# M. REV-IAM finding W4 follow-up: iam_role_unused_90_days per-role records
# ---------------------------------------------------------------------------


# N. FIX-IAM-LIB correction regressions
# ---------------------------------------------------------------------------


def test_c1_narrow_unconditional_deny_does_not_neutralize_full_admin_lib():
    report = is_full_admin(
        [
            doc(allow("*", "*")),
            doc(deny("organizations:LeaveOrganization", "*")),
        ]
    )

    assert report.status is DecisionStatus.ALLOW
    assert report.admin_without_mfa


def test_c1_resource_scoped_unconditional_deny_does_not_neutralize_full_admin_lib():
    report = is_full_admin(
        [
            doc(allow("*", "*")),
            doc(deny("s3:DeleteBucket", "arn:aws:s3:::prod")),
        ]
    )

    assert report.status is DecisionStatus.ALLOW
    assert report.admin_without_mfa


def test_c1_unconditional_full_deny_still_neutralizes_full_admin_lib():
    report = is_full_admin([doc(allow("*", "*"), deny("*", "*"))])

    assert report.status is DecisionStatus.DENY


def test_s2_bool_mfa_deny_false_does_not_block_long_term_access_key_admin():
    report = is_full_admin(
        [
            doc(
                allow("*", "*"),
                deny("*", "*", condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}}),
            )
        ]
    )

    assert report.status is DecisionStatus.ALLOW
    assert report.admin_without_mfa


@pytest.mark.parametrize(
    "condition",
    [
        {"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
        {"StringLike": {"aws:PrincipalOrgID": "o*"}},
        {"StringLike": {"aws:PrincipalOrgID": "o-?*"}},
        {"StringLike": {"aws:PrincipalAccount": "?*"}},
        {"StringLike": {"aws:PrincipalAccount": "1*"}},
    ],
)
def test_c2_public_trust_with_ineffective_principal_conditions_fails(condition):
    trust = doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": "*"},
            "Condition": condition,
        }
    )

    assert is_publicly_assumable(trust) is True


@pytest.mark.parametrize(
    ("provider", "aud_key"),
    [
        ("accounts.google.com", "accounts.google.com:aud"),
        ("graph.facebook.com", "graph.facebook.com:aud"),
        ("www.amazon.com", "www.amazon.com:aud"),
        ("cognito-identity.amazonaws.com", "cognito-identity.amazonaws.com:aud"),
    ],
)
def test_w2_public_federated_idp_without_audience_condition_fails(provider: str, aud_key: str):
    trust = doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Principal": {"Federated": provider},
        }
    )

    assert is_publicly_assumable(trust) is True


def test_w2_public_federated_idp_with_concrete_audience_condition_passes():
    trust = doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Principal": {"Federated": "accounts.google.com"},
            "Condition": {"StringEquals": {"accounts.google.com:aud": "client-id-123"}},
        }
    )

    assert is_publicly_assumable(trust) is False


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("iam:*Policy", "iam:AttachUserPolicy"),
        ("iam:Attach*Policy", "iam:AttachUserPolicy"),
        ("iam:*Role*", "iam:UpdateAssumeRolePolicy"),
        ("iam:PassRol?", "PassRole+EC2"),
        ("ec*:RunInstances", "PassRole+EC2"),
    ],
)
def test_c3_privilege_escalation_uses_full_iam_glob_action_matching(action: str, expected: str):
    statements = [allow(action, "*")]
    if expected == "PassRole+EC2":
        complement = "ec2:RunInstances" if action == "iam:PassRol?" else "iam:PassRole"
        statements.append(allow(complement, "*"))

    assert expected in matched(*statements)


def test_c3_narrow_deny_does_not_cancel_overpermissive_iam_pattern():
    found = matched(allow("iam:*", "*"), deny("iam:DeleteUser", "*"))

    assert "OverPermissiveIAM" in found


def test_w1_arn_equals_uses_arn_wildcard_matching():
    result = evaluate_condition(
        {"ArnEquals": {"aws:SourceArn": "arn:aws:s3:::*"}},
        {"aws:SourceArn": "arn:aws:s3:::bucket"},
    )

    assert result.status is DecisionStatus.ALLOW


# ---------------------------------------------------------------------------
# O. FIX2-IAM-LIB
# ---------------------------------------------------------------------------


R1_CONDITIONAL_DENIES = [
    {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}},
    {"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
    {"BoolIfExists": {"aws:SecureTransport": "false"}},
]


@pytest.mark.parametrize("condition", R1_CONDITIONAL_DENIES)
def test_r1_conditional_full_deny_does_not_cancel_full_admin(condition: dict[str, Any]):
    report = is_full_admin([doc(allow("*", "*"), deny("*", "*", condition=condition))])

    assert report.status is DecisionStatus.ALLOW
    assert report.admin_without_mfa


@pytest.mark.parametrize("condition", R1_CONDITIONAL_DENIES)
def test_r1_conditional_full_deny_does_not_cancel_privilege_escalation(
    condition: dict[str, Any],
):
    found = matched(
        allow(CREATE_POLICY_VERSION, "*"),
        deny("*", "*", condition=condition),
    )

    assert CREATE_POLICY_VERSION_COMBO in found


def test_a_sugg_narrow_deny_with_unknown_condition_does_not_make_admin_unknown():
    report = is_full_admin(
        [
            doc(
                allow("*", "*"),
                deny(
                    "s3:DeleteBucket",
                    "*",
                    condition={"BinaryEquals": {"k": "v"}},
                ),
            )
        ]
    )

    assert report.status is DecisionStatus.ALLOW
    assert report.admin_without_mfa


@pytest.mark.parametrize(
    ("provider", "key"),
    [
        ("graph.facebook.com", "graph.facebook.com:app_id"),
        ("www.amazon.com", "www.amazon.com:app_id"),
    ],
)
def test_w2b_public_federated_idp_with_provider_app_id_condition_passes(provider: str, key: str):
    trust = doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Principal": {"Federated": provider},
            "Condition": {"StringEquals": {key: "123456"}},
        }
    )

    assert is_publicly_assumable(trust) is False


@pytest.mark.parametrize("condition", R1_CONDITIONAL_DENIES)
def test_r1_conditional_deny_does_not_cancel_broad_action_finding(
    condition: dict[str, Any],
):
    document = doc(
        allow(MFA_ACTION, "*"),
        deny(MFA_ACTION, "*", condition=condition),
    )

    assert MFA_ACTION in broad_document(document)


@pytest.mark.parametrize("condition", R1_CONDITIONAL_DENIES)
def test_r1_conditional_deny_does_not_cancel_wildcard_delete_finding(
    condition: dict[str, Any],
):
    report = wildcard_delete_report(
        doc(
            allow("iam:Delete*", "*"),
            deny("iam:Delete*", "*", condition=condition),
        ),
        partition="aws",
        account_id=ACCOUNT,
    )

    assert len(report.allowed) >= 2


@pytest.mark.parametrize("condition", R1_CONDITIONAL_DENIES)
def test_r1_conditional_deny_does_not_cancel_assume_role_identity_grant(
    condition: dict[str, Any],
):
    assessment = identity_assume_state(
        [
            doc(
                allow("sts:AssumeRole", "*"),
                deny("sts:AssumeRole", "*", condition=condition),
            )
        ],
        ADMIN_ARN,
    )

    assert assessment.state is IdentityState.ALLOWED


# P. FIX2-IAM-CHECKS
# ---------------------------------------------------------------------------

# --- W4b: credential-report checks must not abort on one malformed row ------


# --- W4c: malformed entries must not share one resource id -------------------


# ---------------------------------------------------------------------------
# Q. REV-IAM-5 library
# ---------------------------------------------------------------------------

# --- #6: posture must never deny on a key the requester can choose ----------

UNFIXED_KEY_CONDITIONS: dict[str, dict[str, Any]] = {
    "forall_any_negated": {"ForAnyValue:StringNotEquals": {"aws:TagKeys": "x"}},
    "plain_negated": {"StringNotEquals": {"aws:TagKeys": "x"}},
    "negated_like": {"ArnNotLike": {"aws:SourceArn": "arn:aws:iam::*:root"}},
    "forall_values": {"ForAllValues:StringEquals": {"aws:SourceAccount": "111122223333"}},
    "if_exists": {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abc"}},
    "positive_equals": {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}},
    "not_null": {"Null": {"aws:MultiFactorAuthPresent": "true"}},
}


@pytest.mark.parametrize(
    "condition", UNFIXED_KEY_CONDITIONS.values(), ids=list(UNFIXED_KEY_CONDITIONS)
)
def test_posture_never_denies_on_keys_the_context_does_not_fix(condition: dict[str, Any]):
    """A requester picks those values, so no such condition can be unsatisfiable."""
    result = evaluate_condition(condition, {}, mode=ConditionMode.POSTURE)

    assert result.status is not DecisionStatus.NOT_ALLOWED


def test_unfixed_negated_condition_keeps_full_admin_visible():
    admin_doc = doc(
        {
            "Effect": "Allow",
            "Action": "*:*",
            "Resource": "*",
            "Condition": {"ForAnyValue:StringNotEquals": {"aws:TagKeys": "x"}},
        }
    )

    report = is_full_admin([admin_doc])

    assert report.admin_without_mfa is True


# --- #5: a trust NotAction grants an assume action it does not list ----------

TRUST_ALL_ACTIONS = ("sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML")


def _trust_with(**statement_fields: Any) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Allow", "Principal": {"AWS": "*"}}
    statement.update(statement_fields)
    return doc(statement)


@pytest.mark.parametrize(
    ("not_actions", "public"),
    [
        (list(TRUST_ALL_ACTIONS), False),
        (["s3:GetObject", "sts:*"], False),
        (["s3:GetObject"], True),
        (["sts:AssumeRole"], True),
        (["sts:AssumeRole*", "sts:AssumeRoleWith*"], False),
    ],
    ids=[
        "excludes_every_assume_action",
        "excludes_sts_star",
        "unrelated_action_stays_public",
        "excludes_only_assume_role",
        "wildcard_excludes_all_assume_forms",
    ],
)
def test_notaction_trust_grants_exactly_the_assume_actions_it_excludes(
    not_actions: list[str], public: bool
):
    assert is_publicly_assumable(_trust_with(NotAction=not_actions)) is public


def test_assume_role_with_saml_only_trust_is_public():
    trust = doc({"Effect": "Allow", "Action": "sts:AssumeRoleWithSAML", "Principal": {"AWS": "*"}})

    assert is_publicly_assumable(trust) is True


# --- #7: a named-ARN trust still yields to the principal's own explicit Deny --


def test_named_trust_edge_is_removed_by_an_unconditional_identity_deny():
    """Explicit deny wins even where the trust names the principal exactly."""
    edges = _named_edges([doc(deny("sts:AssumeRole", "*"))])

    assert edges == ()


def test_named_trust_edge_survives_a_conditional_deny_and_says_so():
    edges = _named_edges(
        [
            doc(
                deny(
                    "sts:AssumeRole",
                    "*",
                    condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                )
            )
        ]
    )

    assert len(edges) == 1
    assert edges[0].confirmed is True
    assert any("an explicit Deny applies when" in note for note in edges[0].notes)


def test_named_trust_edge_is_undetermined_when_the_deny_cannot_be_evaluated():
    edges = _named_edges(
        [
            doc(
                deny(
                    "sts:AssumeRole",
                    "*",
                    condition={"FutureOperator": {"aws:PrincipalOrgID": "o-1"}},
                )
            )
        ]
    )

    assert len(edges) == 1
    assert edges[0].confirmed is False
    assert "FutureOperator" in (edges[0].reason or "")


# --- #2: an unconditional NotAction / NotResource Deny removes admin --------


def _deny(**fields: Any) -> dict[str, Any]:
    """Deny statement; ``condition=`` is mapped to the AWS ``Condition`` key."""
    statement: dict[str, Any] = {"Effect": "Deny"}
    condition = fields.pop("condition", None)
    statement.update(fields)
    if condition is not None:
        statement["Condition"] = condition
    return statement


def test_notaction_deny_reports_admin_and_annotates_the_exclusion():
    """R6-1 reversed R5-#2: an exclusion Deny may over-report, never hide admin."""
    document = doc(allow("*:*", "*"), _deny(NotAction=["s3:GetObject"], Resource="*"))

    report = is_full_admin([document])

    assert report.status is DecisionStatus.ALLOW
    assert any("s3:GetObject" in str(gate) for gate in report.gated_by)


def test_notresource_deny_reports_admin_and_annotates_the_exclusion():
    document = doc(
        allow("*:*", "*"),
        _deny(Action=["*:*"], NotResource=f"arn:aws:iam::{ACCOUNT}:role/Sandbox"),
    )

    report = is_full_admin([document])

    assert report.status is DecisionStatus.ALLOW
    assert any("Sandbox" in str(gate) for gate in report.gated_by)


def test_conditional_notaction_deny_still_leaves_admin():
    document = doc(
        allow("*:*", "*"),
        _deny(
            NotAction=["s3:GetObject"],
            Resource="*",
            condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        ),
    )

    report = is_full_admin([document])

    assert report.admin_without_mfa is True


def test_notaction_deny_is_reported_and_never_cancels_in_privesc():
    """R6-1 reversed R5-#2 for privesc too: the finding survives, annotated."""
    found = find_privilege_escalation(
        [
            doc(
                allow("iam:CreatePolicyVersion", "*"),
                _deny(NotAction=["s3:GetObject"], Resource="*"),
            )
        ]
    )

    assert "CreatePolicyVersion" in found.exploitable_without_mfa
    assert any("s3:GetObject" in str(gate) for gate in found.gated_by["CreatePolicyVersion"])


def test_notaction_deny_is_reported_and_never_cancels_broad_resource_grant():
    allowed, _, _ = broad_action_decisions(
        doc(allow(MFA_ACTION, "*"), _deny(NotAction=["s3:GetObject"], Resource="*")),
        (MFA_ACTION,),
        partition="aws",
        account_id=ACCOUNT,
    )

    assert allowed == {MFA_ACTION}


def test_notaction_deny_is_reported_and_never_cancels_an_identity_assume_grant():
    assessment = identity_assume_state(
        [
            doc(
                allow("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT}:role/Admin"),
                _deny(NotAction=["s3:GetObject"], Resource="*"),
            )
        ],
        f"arn:aws:iam::{ACCOUNT}:role/Admin",
    )

    assert assessment.state is IdentityState.ALLOWED
    assert assessment.conditional_denies


# --- #3, #1, #10: the three MFA scenarios ----------------------------------

MFA_ABSENT_DOC = doc(
    {
        "Effect": "Allow",
        "Action": "*:*",
        "Resource": "*",
        "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}},
    }
)

ENFORCE_MFA_DENY = doc(
    {"Effect": "Allow", "Action": "*:*", "Resource": "*"},
    _deny(
        Action=["*"],
        Resource="*",
        condition={"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
    ),
)


def test_if_exists_mfa_grant_is_reachable_without_mfa():
    """#3: a long-term access key request carries no MFA key, so IfExists passes."""
    report = is_full_admin([MFA_ABSENT_DOC])

    assert report.admin_without_mfa is True


def test_mfa_only_deny_moves_admin_to_the_with_mfa_scenario():
    """#1: a Deny keyed only on MFA context keys is decided per scenario."""
    report = is_full_admin([ENFORCE_MFA_DENY])

    assert report.admin_without_mfa is False
    assert report.admin_only_with_mfa is True
    assert report.status is DecisionStatus.ALLOW


def test_mfa_only_deny_moves_escalation_to_only_with_mfa():
    document = doc(
        allow("iam:CreatePolicyVersion", "*"),
        _deny(
            Action=["*"],
            Resource="*",
            condition={"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
        ),
    )

    found = find_privilege_escalation([document])

    assert "CreatePolicyVersion" not in found.exploitable_without_mfa
    assert "CreatePolicyVersion" in found.only_with_mfa


def test_unevaluable_deny_condition_is_unresolved_not_allowed():
    """#10: an unknown in a without-MFA scenario surfaces instead of disappearing."""
    document = doc(
        {"Effect": "Allow", "Action": "*:*", "Resource": "*"},
        _deny(
            Action=["*:*"],
            Resource="*",
            condition={"FutureOperator": {"aws:MultiFactorAuthPresent": "true"}},
        ),
    )

    assert is_full_admin([document]).status is DecisionStatus.UNKNOWN
    assert find_privilege_escalation([document]).unknown


# --- #4: the root row is skipped before any field is parsed -----------------


# --- #8: unreadable booleans in the programmatic check ----------------------


# --- #9: non-object RoleDetailList entries ---------------------------------


# ---------------------------------------------------------------------------
# S. REV-IAM-6
# ---------------------------------------------------------------------------

# --- R6-1: an exclusion-list Deny never removes full admin -------------------

EXCLUSION_DENIES: dict[str, dict[str, Any]] = {
    "not_action_star": _deny(NotAction="*", Resource="*"),
    "not_resource_star": _deny(Action="*", NotResource="*"),
    "not_action_iam_star": _deny(NotAction="iam:*", Resource="*"),
    "not_action_list": _deny(NotAction=["s3:GetObject"], Resource="*"),
    "not_resource_list": _deny(Action=["*:*"], NotResource=f"arn:aws:iam::{ACCOUNT}:role/Sandbox"),
    "empty_not_action": _deny(NotAction=[], Resource="*"),
}


@pytest.mark.parametrize("statement", EXCLUSION_DENIES.values(), ids=list(EXCLUSION_DENIES))
def test_exclusion_deny_leaves_admin_reported(statement: dict[str, Any]):
    """Conservative rule: such a Deny may over-report, never produce a false PASS."""
    report = is_full_admin([doc(allow("*:*", "*"), statement)])

    assert report.admin_without_mfa is True
    assert report.status is DecisionStatus.ALLOW


def test_exclusion_deny_annotation_reaches_consumers():
    document = doc(allow("*:*", "*"), _deny(NotAction=["s3:GetObject"], Resource="*"))

    report = is_full_admin([document])

    assert any("NotAction" in str(gate) or "except" in str(gate) for gate in report.gated_by)


def test_unconditional_star_deny_still_removes_admin():
    report = is_full_admin([doc(allow("*:*", "*"), _deny(Action=["*"], Resource=["*"]))])

    assert report.admin_without_mfa is False


@pytest.mark.parametrize(
    ("name", "statement"),
    [
        ("not_action", _deny(NotAction=["s3:GetObject"], Resource="*")),
        ("not_resource", _deny(Action=["*"], NotResource=f"arn:aws:iam::{ACCOUNT}:role/Admin")),
    ],
    ids=["not_action", "not_resource"],
)
def test_exclusion_deny_never_cancels_in_any_consumer(name: str, statement: dict[str, Any]):
    """One rule across admin, privesc, broad_permissions and assume_graph."""
    target_arn = f"arn:aws:iam::{ACCOUNT}:role/Admin"

    assert (
        find_privilege_escalation(
            [doc(allow("iam:CreatePolicyVersion", "*"), statement)]
        ).exploitable_without_mfa
        != ()
    )
    allowed, _, _ = broad_action_decisions(
        doc(allow(MFA_ACTION, "*"), statement), (MFA_ACTION,), partition="aws", account_id=ACCOUNT
    )
    assert allowed == {MFA_ACTION}
    assessment = identity_assume_state(
        [doc(allow("sts:AssumeRole", target_arn), statement)], target_arn
    )
    assert assessment.state is IdentityState.ALLOWED
    assert assessment.conditional_denies


def test_exclusion_deny_is_annotated_in_broad_permissions():
    statement = _deny(NotAction=["s3:GetObject"], Resource="*")

    _, _, gates = broad_action_decisions(
        doc(allow(MFA_ACTION, "*"), statement), (MFA_ACTION,), partition="aws", account_id=ACCOUNT
    )

    assert any("s3:GetObject" in str(gate) for gate in gates)


def test_empty_not_action_deny_is_annotated_and_keeps_admin():
    report = is_full_admin([doc(allow("*:*", "*"), _deny(NotAction=[], Resource="*"))])

    assert report.admin_without_mfa is True
    assert any("nothing" in str(gate) for gate in report.gated_by)


# --- R6-2: a no-MFA request carries no MFA age key --------------------------

STALE_MFA_DENY = _deny(
    Action=["*"],
    Resource="*",
    condition={"NumericGreaterThan": {"aws:MultiFactorAuthAge": "3600"}},
)


def test_stale_age_deny_does_not_apply_without_mfa():
    """AWS sends no aws:MultiFactorAuthAge at all when MFA was not used."""
    report = is_full_admin([doc(allow("*:*", "*"), STALE_MFA_DENY)])

    assert report.admin_without_mfa is True


def test_stale_age_deny_does_not_apply_without_mfa_in_privesc():
    document = doc(allow("iam:CreatePolicyVersion", "*"), STALE_MFA_DENY)

    found = find_privilege_escalation([document])

    assert "CreatePolicyVersion" in found.exploitable_without_mfa


def test_recent_mfa_age_grant_stays_only_with_mfa():
    """The scenario fix must not make an age-gated Allow look keyless."""
    document = doc(
        {
            "Effect": "Allow",
            "Action": "iam:CreatePolicyVersion",
            "Resource": "*",
            "Condition": {"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}},
        }
    )

    found = find_privilege_escalation([document])

    assert "CreatePolicyVersion" not in found.exploitable_without_mfa
    assert "CreatePolicyVersion" in found.only_with_mfa


# --- R6-3: what may (and may not) leave an assume edge undetermined ---------


def _named_edges(documents: list[Any]) -> list[Any]:
    """Edges into Admin from a trust that names alice's exact ARN."""
    return build_edges(
        target="role/Admin",
        target_arn=ADMIN_ARN,
        analysis=analyze_trust(
            trust_principals({"AWS": ALICE_ARN}), account_id=ACCOUNT, partition="aws"
        ),
        nodes=(AssumeNode(node_id="user/alice", arn=ALICE_ARN, documents=tuple(documents)),),
    )


def test_unevaluable_deny_leaves_a_named_edge_undetermined():
    """Only a possible Deny may hold back a trust that names the principal."""
    documents = [
        doc(allow("sts:AssumeRole", ADMIN_ARN)),
        doc(
            _deny(
                Action="sts:AssumeRole",
                Resource="*",
                condition={"FutureOperator": {"aws:PrincipalOrgID": "o-1"}},
            )
        ),
    ]

    assessment = identity_assume_state(documents, ADMIN_ARN)
    edges = _named_edges(documents)

    assert assessment.state is IdentityState.ALLOWED
    assert assessment.deny_unresolved
    assert [edge.confirmed for edge in edges] == [False]
    assert "FutureOperator" in (edges[0].reason or "")


def test_unparsable_document_does_not_downgrade_a_named_edge():
    """An unreadable document is not a denial: the trust grants on its own."""
    documents = [doc(allow("sts:AssumeRole", ADMIN_ARN)), "{not a policy"]

    assessment = identity_assume_state(documents, ADMIN_ARN)
    edges = _named_edges(documents)

    assert assessment.deny_unresolved is None
    assert assessment.unreadable_documents
    assert [edge.confirmed for edge in edges] == [True]


def test_unresolved_allow_condition_does_not_downgrade_a_named_edge():
    """An Allow nobody can evaluate is not a reason to doubt a named trust."""
    documents = [
        doc(allow("s3:GetObject", "*", condition={"FutureOperator": {"aws:PrincipalOrgID": "o-1"}}))
    ]

    edges = _named_edges(documents)

    assert [edge.confirmed for edge in edges] == [True]


def test_unreadable_document_still_holds_back_an_identity_edge():
    """For an identity-based hop the grant itself cannot be verified."""
    edges = build_edges(
        target="role/Admin",
        target_arn=ADMIN_ARN,
        analysis=analyze_trust(
            trust_principals(ROOT_PRINCIPAL), account_id=ACCOUNT, partition="aws"
        ),
        nodes=(AssumeNode(node_id="user/alice", arn=ALICE_ARN, documents=("{not a policy",)),),
    )

    assert len(edges) == 1
    assert edges[0].confirmed is False
    assert edges[0].basis is EdgeBasis.IDENTITY


def test_conditional_deny_annotation_reaches_identity_grant_edges():
    """A conditional Deny is reported on identity-based edges, not only named ones."""
    alice_document = doc(
        allow("sts:AssumeRole", ADMIN_ARN),
        _deny(
            Action="sts:AssumeRole",
            Resource="*",
            condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        ),
    )
    edges = build_edges(
        target="role/Admin",
        target_arn=ADMIN_ARN,
        analysis=analyze_trust(
            trust_principals(ROOT_PRINCIPAL), account_id=ACCOUNT, partition="aws"
        ),
        nodes=(AssumeNode(node_id="user/alice", arn=ALICE_ARN, documents=(alice_document,)),),
    )

    assert len(edges) == 1
    assert edges[0].confirmed is True
    assert edges[0].basis is EdgeBasis.IDENTITY
    assert any("an explicit Deny applies when" in note for note in edges[0].notes)


# --- R6-4: one unreadable role record must not end the audit ----------------


# T. REV-IAM-6 R6-5
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# U. PI-1: an empty Condition block is no condition
# ---------------------------------------------------------------------------
"""PI-1: AWS evaluates ``"Condition": {}`` as an absent Condition.

Five decision points read that key as "present or absent", so an
unconditional-in-practice ``Deny *`` on ``*`` written with an empty Condition
block stopped cancelling. At check level that is a FAIL the account does not
have, which is the direction a reviewer trusts least after reading a green
finding list.
"""

EMPTY_CONDITION: dict[str, Any] = {}
DELETE_PAIR = ["iam:DeleteAccessKey", "iam:DeleteLoginProfile"]


def test_unattached_policy_deny_with_empty_condition_cancels_admin():
    """An empty Condition on a full Deny cancels admin just as an absent one does."""
    deny_all = {"Effect": "Deny", "Action": "*", "Resource": "*"}
    absent = is_full_admin([doc(allow("*", "*"), deny_all)]).status
    emptied = is_full_admin(
        [doc(allow("*", "*"), dict(deny_all, Condition=EMPTY_CONDITION))]
    ).status
    narrowed = is_full_admin(
        [doc(allow("*", "*"), dict(deny_all, Condition={"StringEquals": {"aws:username": "bob"}}))]
    ).status

    assert absent is DecisionStatus.DENY
    assert emptied is absent
    assert narrowed is DecisionStatus.ALLOW


def test_wildcard_delete_deny_with_empty_condition_cancels_the_grant() -> None:
    """The same rule holds for the pure broad-permissions evaluator."""
    deny_all = {"Effect": "Deny", "Action": "*", "Resource": "*"}

    def allowed(deny_statement: dict[str, Any]) -> frozenset[str]:
        return wildcard_delete_report(
            doc(allow(DELETE_PAIR), deny_statement), partition="aws", account_id=ACCOUNT
        ).allowed

    absent = allowed(deny_all)
    emptied = allowed(dict(deny_all, Condition=EMPTY_CONDITION))
    narrowed = allowed(dict(deny_all, Condition={"StringEquals": {"aws:username": "bob"}}))

    assert absent == frozenset()
    assert emptied == absent
    assert narrowed == frozenset(DELETE_PAIR)


# ---------------------------------------------------------------------------
# V. PI-2: a customer-managed policy without an Arn must still get a result
# ---------------------------------------------------------------------------
"""PI-2: an unidentifiable policy entry is reported, not dropped."""


# ---------------------------------------------------------------------------
# W. PEND-3A: unsatisfiable trust conditions do not create role-chain edges
# ---------------------------------------------------------------------------


def test_role_chain_ignores_unsatisfiable_numeric_mfa_age_trust_condition() -> None:
    trust = doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:user/alice"},
            "Condition": {"NumericLessThan": {"aws:MultiFactorAuthAge": 0}},
        }
    )

    analysis = analyze_trust(trust, account_id=ACCOUNT, partition="aws")
    assert analysis.grants == ()
    assert (
        build_edges(
            target="role/Admin",
            target_arn=ADMIN_ARN,
            analysis=analysis,
            nodes=(AssumeNode(node_id="user/alice", arn=ALICE_ARN),),
        )
        == ()
    )


def test_role_chain_keeps_unreadable_trust_condition_manual() -> None:
    trust = doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:user/alice"},
            "Condition": {"FutureOperator": {"aws:PrincipalOrgID": "o-example"}},
        }
    )

    analysis = analyze_trust(trust, account_id=ACCOUNT, partition="aws")
    edges = build_edges(
        target="role/Admin",
        target_arn=ADMIN_ARN,
        analysis=analysis,
        nodes=(AssumeNode(node_id="user/alice", arn=ALICE_ARN),),
    )
    assert len(edges) == 1
    assert edges[0].confirmed is False
    assert "FutureOperator" in (edges[0].reason or "")
