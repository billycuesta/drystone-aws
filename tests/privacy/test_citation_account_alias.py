"""Chat citations use the project's own account alias and resolve back to the same evidence."""

import json

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation, read_citation_text
from drystone.privacy.account_aliases import (
    OWN_ALIAS,
    mask_tool_accounts,
    resolve_account_aliases,
    resolve_citation_input,
)
from drystone.project.snapshots import current_snapshot
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_reading import call_tool, save_full_snapshot
from tests.project.test_project_store import make_project

FOREIGN = "987654321098"
TIMESTAMP = "20261216T101010123456Z"


def _saved_name(directory):
    _, name = current_snapshot(directory)[("iam/account_summary", "global")]
    return name


@pytest.mark.parametrize("language", ["en", "es"])
def test_own_account_citation_is_masked_with_report_alias(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    own = project.account_id
    token = f"[[evidence:{own}-{TIMESTAMP}/iam/users@global]]"
    masked = mask_tool_accounts(token, directory, own, language)
    assert own not in masked
    assert masked == f"[[evidence:{OWN_ALIAS}-{TIMESTAMP}/iam/users@global]]"
    assert resolve_account_aliases(masked, directory) == token


@pytest.mark.parametrize("language", ["en", "es"])
def test_foreign_snapshot_citation_uses_alias_and_timestamp_is_not_an_account(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    token = f"[[evidence:{FOREIGN}-{TIMESTAMP}/iam/users@global]]"
    masked = mask_tool_accounts(token, directory, project.account_id, language)
    assert FOREIGN not in masked
    assert masked.startswith("[[evidence:external-account-a-" + TIMESTAMP)
    aliases = json.loads((directory / "account-aliases.json").read_text())
    assert aliases == [FOREIGN]
    assert resolve_account_aliases(masked, directory) == token


@pytest.mark.parametrize("language", ["en", "es"])
def test_alias_citation_input_resolves_to_the_same_snapshot_evidence(tmp_path, language):
    project = make_project(language=language)
    own = project.account_id
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(
        directory,
        project,
        [entry("iam/account_summary", "global", {"Users": 3}, CollectionStatus.collected)],
    )
    real_name = _saved_name(directory)
    assert real_name.startswith(own)
    alias_name = OWN_ALIAS + real_name[len(own) :]
    aliased = {"snapshot": alias_name, "key": "iam/account_summary", "region": "global"}
    real = {"snapshot": real_name, "key": "iam/account_summary", "region": "global"}
    assert resolve_citation_input(aliased, directory) == real
    by_alias = SnapshotCitation(**resolve_citation_input(aliased, directory))
    by_real = SnapshotCitation(**real)
    assert check_citation(directory, by_alias).exists
    assert read_citation_text(directory, by_alias) == read_citation_text(directory, by_real)
    assert "Users" in read_citation_text(directory, by_alias)


def test_citation_input_without_alias_is_left_alone(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    value = {
        "snapshot": f"{project.account_id}-{TIMESTAMP}",
        "key": "iam/users",
        "region": "global",
    }
    assert resolve_citation_input(value, directory) is value
    assert not (directory / "account-aliases.json").exists()


@pytest.mark.parametrize("language", ["en", "es"])
def test_read_evidence_output_shows_alias_not_own_account(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    own = project.account_id
    save_full_snapshot(
        directory,
        project,
        [entry("iam/account_summary", "global", {"Users": 3}, CollectionStatus.collected)],
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    out = call_tool(
        tmp_path, project.slug, "read_evidence", key="iam/account_summary", region="global"
    )
    assert own not in out
    assert f"[[evidence:{OWN_ALIAS}-" in out
