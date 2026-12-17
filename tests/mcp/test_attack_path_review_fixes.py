"""Security review regressions through saved-project MCP reads."""

import pytest

from tests.mcp.test_administrative_permissions import BROAD, auth, inline
from tests.mcp.test_data_store_inventory import EAST, review
from tests.mcp.test_key_policies import EXTERNAL
from tests.mcp.test_reading import entry, identity_role, identity_user


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "item,action,marker",
    [
        ("8.4", "iam:PutUserPolicy", "account:administration"),
        ("8.7", "cloudtrail:StopLogging", "control:logging"),
    ],
)
def test_only_engine_selected_paths_are_rendered(
    tmp_path, monkeypatch, language, item, action, marker
):
    from drystone.facts import attack_paths

    user = identity_user(
        "operator",
        UserPolicyList=[inline("Grant", {"Effect": "Allow", "Action": action, "Resource": "*"})],
    )
    _, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    monkeypatch.setattr(
        attack_paths,
        "search_paths",
        lambda *a, **k: attack_paths.PathSearch(paths=(), capped=1, limit_cut=0, exhausted=False),
    )
    assert marker not in tool("phase_facts", detail=True, item_id=item, page=2)
    summary = tool("phase_facts", detail=True, item_id=item)
    assert ("truncated candidates: 1" if language == "en" else "candidatos truncados: 1") in summary


@pytest.mark.parametrize("language", ["en", "es"])
def test_external_role_name_never_leaves_saved_evidence(tmp_path, language):
    foreign_name = "ForeignOrganisationSecretName"
    role = identity_role(
        foreign_name,
        RolePolicyList=[inline("Admin", {"Effect": "Allow", "Action": "*", "Resource": "*"})],
        AssumeRolePolicyDocument={
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": EXTERNAL}, "Action": "sts:AssumeRole"}
            ]
        },
    )
    data = auth()
    data["RoleDetailList"] = [role]
    _, _, tool, _ = review(tmp_path, language, [entry("iam/authorization_details", "global", data)])
    for page in (1, 2):
        output = tool("phase_facts", detail=True, item_id="8.6", page=page, identity=EXTERNAL)
        assert foreign_name not in output
    assert "role_assumption" in tool(
        "phase_facts", detail=True, item_id="8.6", page=2, identity=EXTERNAL
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_component_administrative_signal_is_not_confirmable(tmp_path, language):
    role = identity_role(
        "administrator", RoleId="AROAXAMPLE", RolePolicyList=[inline("Admin", BROAD)]
    )
    function = {
        "FunctionName": "private-function",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:private-function",
        "Role": role["Arn"],
    }
    _, _, tool, _ = review(
        tmp_path,
        language,
        [
            entry("inventory/lambda_functions", EAST, {"count": 1, "resources": [function]}),
        ],
        full=[entry("iam/authorization_details", "global", {**auth(), "RoleDetailList": [role]})],
    )
    detail = tool("phase_facts", detail=True, item_id="8.5", page=2)
    assert "attached_role" in detail
    assert "confirmable=true" not in detail
    assert "confirmable=false" in detail
