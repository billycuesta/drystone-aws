"""Management account trust is cross-account, not third-party trust."""

from tests.mcp.test_reading import (
    AUTH,
    PROVIDERS,
    assume_trust,
    external_access_at_point,
    identities_at_point,
    identities_project,
    identity_role,
)

MANAGER = "210987654321"


def test_management_stacksets_trust_is_internal_in_phase_four(tmp_path):
    role = identity_role(
        "StackSetsExecution",
        AssumeRolePolicyDocument=assume_trust(
            "AWS", f"arn:aws:iam::{MANAGER}:role/StackSetsService"
        ),
    )
    slug, _, snapshot = identities_project(
        tmp_path,
        {
            AUTH: {"RoleDetailList": [role]},
            PROVIDERS: {"saml": [], "oidc": []},
            "organizations/organization": {
                "organization_id": "o-abcdefghij",
                "management_account_id": MANAGER,
            },
        },
    )
    identities, _ = identities_at_point(tmp_path, slug, "4.2")
    (saved_role,) = identities["roles"]
    assert saved_role["proposed_class"] != "third party"
    assert "within organization" in str(saved_role["class_reasons"])
    inactive, _ = identities_at_point(tmp_path, slug, "4.7")
    assert inactive["roles"][0]["proposed_class"] != "third party"
    origins = {
        f"[[evidence:{snapshot}/{key}@global]]"
        for key in (AUTH, PROVIDERS, "organizations/organization")
    }
    external = external_access_at_point(tmp_path, slug, origins)
    principal = external["roles"][0]["statements"][0]["principals"][0]
    assert principal["classification"] == "within organization"
    assert external["account_counts"]["within_organization"] == 1
    assert external["account_counts"]["outside_organization"] == 0


def test_7_11_explains_resource_count_and_cites_separate_management_trust(tmp_path):
    from tests.mcp.test_data_store_inventory import saved
    from tests.mcp.test_key_policies import MANAGER as SEVEN_MANAGER
    from tests.mcp.test_key_policies import org
    from tests.mcp.test_shared_accounts import start

    trust = {
        "RoleDetailList": [
            {
                "RoleName": "StackSetsExecution",
                "Arn": "arn:aws:iam::000000000000:role/StackSetsExecution",
                "AssumeRolePolicyDocument": assume_trust(
                    "AWS", f"arn:aws:iam::{SEVEN_MANAGER}:role/StackSetsService"
                ),
            }
        ]
    }
    _, snapshot, _, read = start(
        tmp_path, "en", [saved(AUTH, "global", trust, "iam:GetAccountAuthorizationDetails"), org()]
    )
    first = read(page=1)
    assert "resource sharing only" in first
    assert "1 distinct cross-account trusting accounts" in first
    assert "including 1 verified organization management" in first
    assert f"[[evidence:{snapshot}/{AUTH}@global]]" in first
    assert f"[[evidence:{snapshot}/organizations/organization@global]]" in first
