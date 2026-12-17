"""8.4 uses saved IAM grants and never treats an unsupported link as verified."""

import pytest

from tests.mcp.test_administrative_permissions import auth, inline
from tests.mcp.test_data_store_inventory import review
from tests.mcp.test_reading import entry, identity_role, identity_user


@pytest.mark.parametrize("language", ["en", "es"])
def test_self_escalation_is_a_distinct_account_objective(tmp_path, language):
    user = identity_user(
        "limited",
        UserPolicyList=[
            inline("Grant", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"})
        ],
    )
    _, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    objective = tool(
        "phase_facts", detail=True, item_id="8.2", page=2, resource_type="account_administration"
    )
    assert (
        "account administration" if language == "en" else "administración de la cuenta"
    ) in objective
    assert "[[evidence:" in objective
    summary = tool(
        "phase_facts", detail=True, item_id="8.4", resource_type="identity", identity=user["Arn"]
    )
    assert "6" in summary and "3" in summary
    assert ("deduced" if language == "en" else "deducido") in summary.lower()
    details = tool("phase_facts", detail=True, item_id="8.4", page=2, identity=user["Arn"])
    assert "limited" in details and "iam:PutUserPolicy" in details
    assert "[[evidence:" in details
    assert "false" in details.lower()
    assert user["Arn"] not in tool(
        "phase_facts", detail=True, item_id="8.4", page=2, identity="other"
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_limited_role_can_grant_its_own_role(tmp_path, language):
    role = identity_role(
        "limited",
        RolePolicyList=[
            inline("Grant", {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*"})
        ],
    )
    data = auth()
    data["RoleDetailList"] = [role]
    _, _, tool, _ = review(tmp_path, language, [entry("iam/authorization_details", "global", data)])
    objective = tool(
        "phase_facts", detail=True, item_id="8.2", page=2, resource_type="account_administration"
    )
    assert "account:administration" in objective and "[[evidence:" in objective
    details = tool("phase_facts", detail=True, item_id="8.4", page=2, identity=role["Arn"])
    assert "iam:PutRolePolicy" in details and "confirmable=false" in details


@pytest.mark.parametrize("language", ["en", "es"])
def test_saved_grant_and_role_trust_are_required(tmp_path, language):
    user = identity_user(
        "limited",
        UserPolicyList=[
            inline("Assume", {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"})
        ],
    )
    role = identity_role(
        "admin",
        RolePolicyList=[inline("Admin", {"Effect": "Allow", "Action": "*", "Resource": "*"})],
        AssumeRolePolicyDocument={
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": user["Arn"]}, "Action": "sts:AssumeRole"}
            ],
        },
    )
    data = auth(user)
    data["RoleDetailList"] = [role]
    _, _, tool, _ = review(tmp_path, language, [entry("iam/authorization_details", "global", data)])
    page = tool("phase_facts", detail=True, item_id="8.4", page=2, identity=user["Arn"])
    assert role["Arn"] in page and "sts:AssumeRole" in page and "[[evidence:" in page
    role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = {"AWS": "000000000000"}
    _, _, other, _ = review(
        tmp_path / "broken", language, [entry("iam/authorization_details", "global", data)]
    )
    assert role["Arn"] not in other(
        "phase_facts", detail=True, item_id="8.4", page=2, identity=user["Arn"]
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_permissions_boundary_breaks_self_escalation(tmp_path, language):
    boundary_arn = "arn:aws:iam::123456789012:policy/Boundary"
    user = identity_user(
        "limited",
        PermissionsBoundary={
            "PermissionsBoundaryType": "PermissionsBoundaryPolicy",
            "PermissionsBoundaryArn": boundary_arn,
        },
        UserPolicyList=[
            inline("Grant", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"})
        ],
    )
    data = auth(
        user,
        policies=[
            {
                "Arn": boundary_arn,
                "DefaultVersionId": "v1",
                "PolicyVersionList": [
                    {
                        "VersionId": "v1",
                        "Document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": "*"}
                            ],
                        },
                    }
                ],
            }
        ],
    )
    _, _, tool, _ = review(tmp_path, language, [entry("iam/authorization_details", "global", data)])
    details = tool("phase_facts", detail=True, item_id="8.4", page=2, identity=user["Arn"])
    assert ("boundary" if language == "en" else "límite") in details.lower()
    assert "[[evidence:" in details
    assert "policy_escalation" not in details


@pytest.mark.parametrize("language", ["en", "es"])
def test_explicit_deny_breaks_self_escalation(tmp_path, language):
    user = identity_user(
        "limited",
        UserPolicyList=[
            inline(
                "Grant",
                {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": "*"},
            )
        ],
    )
    _, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    summary = tool("phase_facts", detail=True, item_id="8.4", identity=user["Arn"])
    assert ("excluded" if language == "en" else "excluido") in summary.lower()
    assert "[[evidence:" in tool(
        "phase_facts", detail=True, item_id="8.4", page=2, identity=user["Arn"]
    )
