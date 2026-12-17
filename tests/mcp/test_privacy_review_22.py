"""Synthetic project privacy regressions for prompts, citations and sidecars."""

import json

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation, read_citation_text
from drystone.logbook.store import append
from drystone.mcp.scribe.extract import extract_pending
from drystone.phases.progress import start_phase
from drystone.privacy.account_aliases import mask_tool_accounts, resolve_account_aliases
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_reading import call_tool, save_full_snapshot
from tests.mcp.test_report_tools import create, listing, reports
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.project.test_project_store import make_project
from tests.report.test_report_data import AUTH, role


@pytest.mark.parametrize("language", ["en", "es"])
def test_aliased_citation_round_trip(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    foreign = "987654321098"
    token = f"[[evidence:{foreign}-snapshot/iam/users@global]]"
    masked = mask_tool_accounts(token, directory, project.account_id, language)
    assert foreign not in masked
    assert "external-account-a" in masked
    assert resolve_account_aliases(masked, directory) == token
    for token in (
        f"[[evidence:snapshot/{foreign}/iam@global]]",
        f"[[file:inputs/{foreign}/record.json]]",
    ):
        masked = mask_tool_accounts(token, directory, project.account_id, language)
        assert foreign not in masked and "external-account-a" in masked
        assert resolve_account_aliases(masked, directory) == token


@pytest.mark.parametrize("language", ["en", "es"])
def test_unsafe_report_scope_is_rejected_without_sidecar(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, [])
    for value in ("987654321098", "contact@example.invalid", "203.0.113.42"):
        result = create(
            tmp_path, project.slug, title="Review", items=["1.1"], filters={"identity": value}
        )
        assert ("report not created" if language == "en" else "no se creó") in result
        assert not list(reports(tmp_path, project.slug).glob("*.json"))


@pytest.mark.parametrize("language", ["en", "es"])
def test_own_account_report_filters_are_accepted_but_sidecar_is_masked(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, [entry(AUTH, "global", {"RoleDetailList": []})])
    own = project.account_id
    filters = {"identity": own, "role": f"{own[:4]}-{own[4:8]}-{own[8:]}"}
    result = create(tmp_path, project.slug, title="Review", items=["5.1"], filters=filters)
    assert ("report not created" if language == "en" else "no se creó") not in result
    (sidecar_path,) = reports(tmp_path, project.slug).glob("*.json")
    raw = sidecar_path.read_text(encoding="utf-8")
    assert own not in raw
    assert f"{own[:4]}-{own[4:8]}-{own[8:]}" not in raw
    stored = json.loads(raw)["scope"]["filters"]
    assert stored != filters
    assert "<ACCOUNT_" in json.dumps(stored)


@pytest.mark.parametrize("language", ["en", "es"])
def test_own_account_filter_report_stays_current(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    own = project.account_id
    save_full_snapshot(
        directory,
        project,
        [
            entry(
                AUTH,
                "global",
                {
                    "UserDetailList": [],
                    "GroupDetailList": [],
                    "RoleDetailList": [role(own, "s3:Get*")],
                    "Policies": [],
                },
            )
        ],
    )
    result = create(
        tmp_path, project.slug, title="Review", items=["5.3"], filters={"identity": own}
    )
    assert ("report not created" if language == "en" else "no se creó") not in result
    sidecar = next(reports(tmp_path, project.slug).glob("*.json"))
    assert own not in sidecar.read_text(encoding="utf-8")
    out = listing(tmp_path, project.slug)
    assert ("current" if language == "en" else "vigente") in out
    assert ("outdated" if language == "en" else "desactualizado") not in out


def test_inventoried_snapshot_ids_get_stable_sorted_letters(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    for account in ("987654321098", "876543210987"):
        (directory / "snapshots" / f"{account}-snapshot").mkdir(parents=True)
    assert "external account B" in mask_tool_accounts(
        "987654321098", directory, project.account_id, "en"
    )
    assert "external account A" in mask_tool_accounts(
        "876543210987", directory, project.account_id, "en"
    )


def test_aliased_snapshot_citation_validates_and_reads(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    name = "987654321098-snapshot"
    manifest = directory / "snapshots" / name / "evidence" / "iam" / "users"
    manifest.mkdir(parents=True)
    from drystone.core.evidence import CollectionStatus
    from tests.facts.test_tables import entry

    row = entry("iam/users", "global", {"users": []}, CollectionStatus.collected)
    (manifest / "global.json").write_text(row.model_dump_json())
    mask_tool_accounts(f"[[evidence:{name}/iam/users@global]]", directory, project.account_id, "en")
    citation = SnapshotCitation(
        snapshot="external-account-a-snapshot", key="iam/users", region="global"
    )
    assert check_citation(directory, citation).exists
    assert "users" in read_citation_text(directory, citation)


@pytest.mark.parametrize("language", ["en", "es"])
def test_backend_receives_masked_saved_context_and_turn(tmp_path, language):
    directory = create_project(
        make_project(language=language, active_phase="phase-1"), base=tmp_path
    )
    start_phase(directory, "phase-1")
    foreign = "987654321098"
    private = f"{foreign} contact@example.invalid 203.0.113.42"
    append(
        directory,
        {"type": "note", "text": private, "origin": "auditor", "confirmed_by_auditor": True},
    )
    _archive(directory, text=private)
    backend = _backend()
    extract_pending(directory, backend)
    assert backend.calls
    for prompt, _, _ in backend.calls:
        for value in (foreign, "contact@example.invalid", "203.0.113.42"):
            assert value not in prompt
        assert "<email>" in prompt and "<ip>" in prompt


@pytest.mark.parametrize("language", ["en", "es"])
def test_mcp_facts_and_evidence_hide_foreign_snapshot_citations(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    foreign = "987654321098"
    save_full_snapshot(
        directory,
        project,
        [
            entry(
                "iam/account_summary",
                "global",
                {"Users": 0, "foreign": foreign},
                CollectionStatus.collected,
            )
        ],
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    evidence = call_tool(
        tmp_path, project.slug, "read_evidence", key="iam/account_summary", region="global"
    )
    facts = call_tool(tmp_path, project.slug, "phase_facts", item_id="1.1")
    for result in (evidence, facts):
        assert foreign not in result
        assert "[[evidence:" in result
    assert ("cuenta externa A" if language == "es" else "external account A") in evidence


def test_alias_map_rejects_unsafe_permissions(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    mask_tool_accounts("987654321098", directory, project.account_id, "en")
    (directory / "account-aliases.json").chmod(0o644)
    with pytest.raises(ValueError, match="Unsafe"):
        mask_tool_accounts("876543210987", directory, project.account_id, "en")
