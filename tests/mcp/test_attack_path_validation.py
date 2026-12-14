"""8.8 validates saved candidates link by link in both languages."""

import pytest

from tests.mcp.test_administrative_permissions import auth, inline
from tests.mcp.test_data_store_inventory import review
from tests.mcp.test_reading import entry, identity_user


@pytest.mark.parametrize("language", ["en", "es"])
def test_validation_links_and_missing_link(tmp_path, language):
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
    summary = tool("phase_facts", item_id="8.8")
    assert ("Considered" if language == "en" else "Considerados") in summary
    assert "truncated" in summary if language == "en" else "truncados" in summary
    detail = tool("phase_facts", item_id="8.8", page=2)
    assert "cloudtrail:StopLogging" in detail
    assert "[[evidence:" in detail
    assert "false" in detail
    assert "cloudtrail:StopLogging" not in tool(
        "phase_facts", item_id="8.8", page=2, identity="other"
    )
