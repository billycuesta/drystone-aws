"""Privacy of saved-project MCP responses at the transport boundary."""

import json

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_reading import call_tool, save_full_snapshot
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    "language,manager,external",
    [
        ("en", "management account", "external account A"),
        ("es", "cuenta de gestión", "cuenta externa A"),
    ],
)
def test_saved_project_outputs_alias_accounts_and_hide_emails(
    tmp_path, language, manager, external
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    management_id = "210987654321"
    foreign_id = "987654321098"
    email = "contact@example.invalid"
    save_full_snapshot(
        directory,
        project,
        [
            entry(
                "organizations/organization",
                "global",
                {
                    "organization_id": "o-example",
                    "management_account_id": management_id,
                },
                CollectionStatus.collected,
            ),
        ],
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    reason = json.dumps(
        {
            "manager": management_id,
            "external": foreign_id,
            "email": email,
            "own": project.account_id,
        }
    )
    record_resolution(directory, "phase-1", "1.1", "blocked", reason=reason)
    for result in (
        call_tool(tmp_path, project.slug, "logbook_read", item_id="1.1"),
        call_tool(tmp_path, project.slug, "logbook_read", item_id="1.1"),
    ):
        assert manager in result
        assert external in result
        assert project.account_id in result
        assert management_id not in result
        assert foreign_id not in result
        assert email not in result
        assert "<email>" in result
    assert json.loads((directory / "account-aliases.json").read_text()) == [
        management_id,
        foreign_id,
    ]
    arn = f"arn:aws:iam::{foreign_id}:role/example"
    second = "876543210987"
    record_resolution(
        directory,
        "phase-1",
        "1.2",
        "blocked",
        reason=f"{arn} {second} {email}",
    )
    result = call_tool(tmp_path, project.slug, "logbook_read", item_id="1.2")
    assert "arn:aws:iam::external-account-a:role/example" in result
    assert ("cuenta externa B" if language == "es" else "external account B") in result
    assert second not in result and email not in result
    assert json.loads((directory / "account-aliases.json").read_text()) == [
        management_id,
        foreign_id,
        second,
    ]
