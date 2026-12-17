"""8.7 candidate control changes from synthetic, saved IAM evidence only."""

import pytest

from tests.mcp.test_administrative_permissions import auth, inline
from tests.mcp.test_data_store_inventory import review
from tests.mcp.test_reading import entry, identity_user


@pytest.mark.parametrize("language", ["en", "es"])
def test_erasure_candidate_and_deny_near_miss(tmp_path, language):
    user = identity_user(
        "operator",
        UserPolicyList=[
            inline(
                "Control", {"Effect": "Allow", "Action": "cloudtrail:StopLogging", "Resource": "*"}
            )
        ],
    )
    _, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    page = tool("phase_facts", detail=True, item_id="8.7", page=2, identity=user["Arn"])
    assert "cloudtrail:StopLogging" in page and "confirmable=false" in page
    assert "[[evidence:" in page
    assert ("deduced" if language == "en" else "deducido") in page
    assert "cloudtrail:StopLogging" not in tool(
        "phase_facts", detail=True, item_id="8.7", page=2, identity="other"
    )
    user["UserPolicyList"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Deny", "Action": "cloudtrail:StopLogging", "Resource": "*"}
    )
    _, _, other, _ = review(
        tmp_path / "deny", language, [entry("iam/authorization_details", "global", auth(user))]
    )
    assert "confirmable=false" not in other("phase_facts", detail=True, item_id="8.7", page=2)


@pytest.mark.parametrize("language", ["en", "es"])
def test_network_persistence_is_deduced_and_filters_are_exact(tmp_path, language):
    user = identity_user(
        "operator",
        UserPolicyList=[
            inline(
                "Network",
                {
                    "Effect": "Allow",
                    "Action": "ec2:AuthorizeSecurityGroupIngress",
                    "Resource": "*",
                },
            )
        ],
    )
    _, _, tool, _ = review(
        tmp_path, language, [entry("iam/authorization_details", "global", auth(user))]
    )
    summary = tool("phase_facts", detail=True, item_id="8.7", resource_type="persistence")
    assert "6" in summary and "3" in summary and "[[evidence:" in summary
    page = tool("phase_facts", detail=True, item_id="8.7", page=2, resource_type="persistence")
    assert "control:network" in page and "confirmable=false" in page
    assert "cloudtrail:StopLogging" not in page
    assert "control:network" not in tool(
        "phase_facts", detail=True, item_id="8.7", page=2, resources=["control:logging"]
    )
    assert "control:network" not in tool(
        "phase_facts", detail=True, item_id="8.7", page=2, region="us-east-1"
    )
