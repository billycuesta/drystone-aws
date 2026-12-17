"""8.6 only follows cited external access to declared objectives."""

import pytest

from tests.mcp.test_data_store_inventory import EAST, buckets, regions, review
from tests.mcp.test_key_policies import EXTERNAL
from tests.mcp.test_reading import entry, identity_role
from tests.mcp.test_sensitivity_declarations import identity, question, reply
from tests.mcp.test_shared_accounts import BUCKETS, capture


def _project(tmp_path, language, *, sensitive=True, shared=True):
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{EXTERNAL}:root"},
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::example-data/*",
            }
        ],
    }
    rows = [
        regions(EAST),
        buckets("example-data"),
    ]
    full = [
        capture(
            BUCKETS,
            [
                {
                    "bucket": "example-data",
                    "region": EAST,
                    "status": "readable",
                    "policy": {
                        "status": "readable",
                        "Policy": policy if shared else {"Statement": []},
                    },
                }
            ],
            "global",
        ),
    ]
    directory, _, tool, _ = review(tmp_path, language, rows, full=full)
    if sensitive:
        request = question(directory, 1, language, identity("s3_bucket", "unknown", "example-data"))
        reply(
            directory,
            1,
            request,
            "yes",
            "Owner",
            sensitivity={
                "store": identity("s3_bucket", "unknown", "example-data"),
                "sensitive": "yes",
            },
        )
    return tool


@pytest.mark.parametrize("language", ["en", "es"])
def test_external_sharing_requires_sensitive_objective_and_link(tmp_path, language):
    tool = _project(tmp_path, language)
    page = tool(
        "phase_facts",
        detail=True,
        item_id="8.6",
        resource_type="external_account",
        identity=EXTERNAL,
    )
    details = tool("phase_facts", detail=True, item_id="8.6", page=2, identity=EXTERNAL)
    assert (
        ("external account A" if language == "en" else "cuenta externa A") in page
        and "6" in page
        and "3" in page
    )
    assert "store_read" in details and "[[evidence:" in details
    assert "confirmable=false" in details
    assert "example-data" not in tool(
        "phase_facts", detail=True, item_id="8.6", page=2, identity="000000000000"
    )
    for variant, options in (
        ("not-sensitive", {"sensitive": False}),
        ("no-sharing", {"shared": False}),
    ):
        near = _project(tmp_path / variant, language, **options)
        output = near("phase_facts", detail=True, item_id="8.6")
        assert ("no path" if language == "en" else "sin ruta") in output.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_saved_external_trust_reaches_admin_but_deny_breaks_boundary(tmp_path, language):
    from tests.mcp.test_administrative_permissions import auth, inline

    def project(where, deny):
        statements = [
            {"Effect": "Allow", "Principal": {"AWS": EXTERNAL}, "Action": "sts:AssumeRole"}
        ]
        if deny:
            statements.append(
                {"Effect": "Deny", "Principal": {"AWS": EXTERNAL}, "Action": "sts:AssumeRole"}
            )
        role = identity_role(
            "external-admin",
            RolePolicyList=[inline("Admin", {"Effect": "Allow", "Action": "*", "Resource": "*"})],
            AssumeRolePolicyDocument={"Version": "2012-10-17", "Statement": statements},
        )
        data = auth()
        data["RoleDetailList"] = [role]
        _, _, tool, _ = review(
            where, language, [entry("iam/authorization_details", "global", data)]
        )
        return tool

    tool = project(tmp_path / "allowed", False)
    start = tool(
        "phase_facts",
        detail=True,
        item_id="8.1",
        resource_type="external_account",
        identity=EXTERNAL,
    )
    assert ("Considered: 1" if language == "en" else "Considerados: 1") in start
    start_detail = tool(
        "phase_facts",
        detail=True,
        item_id="8.1",
        page=2,
        resource_type="external_account",
        identity=EXTERNAL,
    )
    assert (
        "external account A" if language == "en" else "cuenta externa A"
    ) in start_detail and "[[evidence:" in start_detail
    detail = tool("phase_facts", detail=True, item_id="8.6", page=2, identity=EXTERNAL)
    assert "role_assumption" in detail and "sts:AssumeRole" in detail
    assert "[[evidence:" in detail and "confirmable=false" in detail
    assert EXTERNAL not in tool(
        "phase_facts", detail=True, item_id="8.1", page=2, identity="000000000000"
    )
    denied = project(tmp_path / "denied", True)
    assert "role_assumption" not in denied("phase_facts", detail=True, item_id="8.6", page=2)
    assert ("no path" if language == "en" else "sin ruta") in denied(
        "phase_facts", detail=True, item_id="8.6"
    ).lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_external_trust_without_role_permissions_is_not_a_path(tmp_path, language):
    role = identity_role(
        "external-reader",
        AssumeRolePolicyDocument={
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": EXTERNAL}, "Action": "sts:AssumeRole"}
            ]
        },
    )
    from tests.mcp.test_administrative_permissions import auth

    data = auth()
    data["RoleDetailList"] = [role]
    _, _, tool, _ = review(tmp_path, language, [entry("iam/authorization_details", "global", data)])
    output = tool("phase_facts", detail=True, item_id="8.6")
    assert ("external account A" if language == "en" else "cuenta externa A") in output
    assert ("no path" if language == "en" else "sin ruta") in output.lower()
