"""Literal report requests and exact IAM identity selectors over saved projects."""

import json

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.project.store import create_project, project_dir
from tests.facts.test_tables import entry
from tests.mcp.test_reading import (
    call_server_tool,
    identity_role,
    identity_user,
    save_full_snapshot,
)
from tests.mcp.test_report_tools import executive
from tests.project.test_project_store import make_project
from tests.report.test_report_data import saved_project


@pytest.mark.parametrize("language", ["en", "es"])
def test_admin_user_report_excludes_roles_and_non_admin_users(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    admin = {
        "PolicyName": "Admin",
        "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    }
    saved = {
        "UserDetailList": [
            identity_user("editor", UserPolicyList=[admin]),
            identity_user("viewer"),
        ],
        "RoleDetailList": [identity_role("operator", RolePolicyList=[admin])],
        "GroupDetailList": [],
        "Policies": [],
    }
    save_full_snapshot(directory, project, [entry("iam/authorization_details", "global", saved)])
    out = call_server_tool(
        build_server(project.slug, base=tmp_path),
        "report_create",
        title="Administrative users",
        items=["5.1"],
        free_blocks=[executive(tmp_path, project.slug)],
        filters={"identity_kind": "user", "administrative_only": True},
    )
    (html_file,) = (project_dir(project.slug, base=tmp_path) / "reports").glob("*.html")
    html = html_file.read_text()
    metadata = json.loads(html_file.with_suffix(".json").read_text())
    assert html_file.name in out
    assert "editor" in html
    assert "operator" not in html
    assert "viewer" not in html
    assert "identity_kind" in html and "administrative_only" in html
    assert metadata["scope"]["filters"] == {"identity_kind": "user", "administrative_only": True}
    assert "[[evidence:" in html


@pytest.mark.parametrize("language", ["en", "es"])
def test_usual_single_phase_summary_blocks_create_file_first_try(tmp_path, language):
    slug = saved_project(tmp_path, language=language)
    out = call_server_tool(
        build_server(slug, base=tmp_path),
        "report_create",
        title="Phase summary",
        phase="phase-5",
        free_blocks=[
            executive(tmp_path, slug, "General conclusion.", arguments={"phase": "phase-5"}),
            {"block": {"type": "limits", "items": ["Only saved facts were reviewed."]}},
            {"block": {"type": "notice", "level": "info", "text": "Draft."}},
        ],
    )
    (html_file,) = (project_dir(slug, base=tmp_path) / "reports").glob("*.html")
    html = html_file.read_text()
    assert html_file.name in out
    # Phase 5 has no highlights in this project: the summary says so instead of taking points.
    assert engine_text("report.summary.no_highlights", language) in html
    assert "Only saved facts were reviewed." in html
