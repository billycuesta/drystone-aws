import pytest

from drystone.ai.config import AIConfig, save_config
from drystone.logbook.citations import SnapshotCitation, check_citation, read_citation_text
from drystone.logbook.store import read_logbook
from drystone.mcp import auto_items
from drystone.mcp.server import build_server
from drystone.phases.progress import record_resolution, start_phase
from drystone.project.store import create_project, load_project, save_project
from tests.facts.test_tables import entry
from tests.mcp.test_reading import call_server_tool, call_tool, save_full_snapshot, unalias
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    ("snapshot_kind", "project_language", "global_language", "expected"),
    [
        ("full", "en", "es", "en"),
        ("full", "es", "en", "es"),
        ("full", None, "es", "es"),
        ("full", None, "fr", "en"),
        ("inventory", None, "en", "en"),
        (None, None, "en", "en"),
    ],
)
def test_phase_start_addresses_identity_only_with_full_snapshot(
    tmp_path, snapshot_kind, project_language, global_language, expected
):
    save_config(AIConfig(language=global_language))
    project = make_project(language=project_language)
    directory = create_project(project, base=tmp_path)
    arn = f"arn:{project.partition}:iam::{project.account_id}:user/auditor"
    if snapshot_kind is not None:
        name = save_full_snapshot(
            directory,
            project,
            [entry("iam/account_summary", "global", {})],
            collected_by=arn,
            kind=snapshot_kind,
        )
    started = call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    reviews = read_logbook(directory).by_type("item_reviewed")
    if snapshot_kind != "full":
        assert not reviews
        return
    assert "Required progress: 1/7" in started
    [row] = reviews
    review = row.entry
    assert (review.phase_id, review.item_id, review.resolution, review.origin) == (
        "phase-1",
        "1.1",
        "reviewed",
        "agent_proposed",
    )
    assert arn in review.conclusion and "STS" in review.conclusion
    if expected == "es":
        assert (
            f"La cuenta de AWS {project.account_id} se verificó mediante STS" in review.conclusion
        )
    else:
        assert f"AWS account {project.account_id} was verified through STS" in review.conclusion
    assert review.citations == (
        SnapshotCitation(snapshot=name, key="snapshot/manifest", region="global"),
    )
    citation = review.citations[0]
    assert check_citation(directory, citation).exists
    assert project.account_id in read_citation_text(directory, citation)
    assert arn in read_citation_text(directory, citation)
    manifest_read = unalias(
        call_tool(tmp_path, project.slug, "read_evidence", key="snapshot/manifest", region="global")
    )
    assert project.account_id in manifest_read
    assert f"[[evidence:{name}/snapshot/manifest@global]]" in manifest_read
    # The MCP action returns English progress, not the generated logbook prose.
    assert review.conclusion not in started
    saved = load_project(project.slug, base=tmp_path)
    save_project(
        project.slug,
        saved.model_copy(update={"language": "en" if expected == "es" else "es"}),
        base=tmp_path,
    )
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()
    history = call_tool(tmp_path, project.slug, "logbook_read", item_id="1.1")
    assert f"item_reviewed evidence 1.1 - {review.conclusion}" in history
    assert logbook.read_bytes() == before


def test_manifest_citation_rejects_invalid_and_linked_manifest(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    name = save_full_snapshot(
        directory,
        project,
        [entry("iam/account_summary", "global", {})],
        collected_by=f"arn:{project.partition}:iam::{project.account_id}:user/auditor",
    )
    citation = SnapshotCitation(snapshot=name, key="snapshot/manifest", region="global")
    manifest = directory / "snapshots" / name / "manifest.json"
    manifest.write_text("{}", encoding="utf-8")
    assert not check_citation(directory, citation).exists
    assert read_citation_text(directory, citation).startswith("Unavailable:")
    manifest.unlink()
    target = tmp_path / "other.json"
    target.write_text("{}", encoding="utf-8")
    manifest.symlink_to(target)
    assert not check_citation(directory, citation).exists
    assert read_citation_text(directory, citation).startswith("Unavailable:")


def test_identity_resolution_does_not_replace_existing_review(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    record_resolution(directory, "phase-1", "1.1", "blocked", reason="Awaiting access")
    save_full_snapshot(
        directory,
        project,
        [entry("iam/account_summary", "global", {})],
        collected_by=f"arn:{project.partition}:iam::{project.account_id}:user/auditor",
    )
    auto_items.address_identity(directory)
    [row] = read_logbook(directory).by_type("item_reviewed")
    assert row.entry.resolution == "blocked"


@pytest.fixture
def existing_phase_one(tmp_path):
    project = make_project(active_phase="phase-1")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    return project, directory


def save_identity_snapshot(directory, project, kind="full"):
    return save_full_snapshot(
        directory,
        project,
        [entry("iam/account_summary", "global", {})],
        collected_by=f"arn:{project.partition}:iam::{project.account_id}:user/auditor",
        kind=kind,
    )


@pytest.mark.parametrize("snapshot_kind", ["full", "inventory", None])
def test_server_start_backfills_identity_once(tmp_path, existing_phase_one, snapshot_kind):
    project, directory = existing_phase_one
    if snapshot_kind is not None:
        save_identity_snapshot(directory, project, snapshot_kind)
    assert not read_logbook(directory).by_type("item_reviewed")

    build_server(project.slug, base=tmp_path)

    reviews = read_logbook(directory).by_type("item_reviewed")
    if snapshot_kind == "full":
        [row] = reviews
        assert (row.entry.phase_id, row.entry.item_id, row.entry.resolution) == (
            "phase-1",
            "1.1",
            "reviewed",
        )
    else:
        assert not reviews
    build_server(project.slug, base=tmp_path)
    assert read_logbook(directory).by_type("item_reviewed") == reviews


@pytest.mark.parametrize("snapshot_kind", ["full", "inventory", None])
def test_phase_status_backfills_identity_once_after_startup(
    tmp_path, existing_phase_one, snapshot_kind
):
    project, directory = existing_phase_one
    server = build_server(project.slug, base=tmp_path)
    if snapshot_kind is not None:
        save_identity_snapshot(directory, project, snapshot_kind)
    assert not read_logbook(directory).by_type("item_reviewed")

    status = call_server_tool(server, "phase_status")

    reviews = read_logbook(directory).by_type("item_reviewed")
    if snapshot_kind == "full":
        assert "Required progress: 1/7" in status
        [row] = reviews
        assert (row.entry.item_id, row.entry.resolution) == ("1.1", "reviewed")
    else:
        assert "Required progress: 0/7" in status
        assert not reviews
    call_server_tool(server, "phase_status", phase_id="phase-1")
    assert read_logbook(directory).by_type("item_reviewed") == reviews


def test_pending_server_start_does_not_backfill_existing_project(tmp_path, existing_phase_one):
    project, directory = existing_phase_one
    save_identity_snapshot(directory, project)

    build_server(project.slug, base=tmp_path, pending=True)

    assert not read_logbook(directory).by_type("item_reviewed")


@pytest.mark.parametrize("error", [OSError, RuntimeError])
def test_identity_write_failure_does_not_break_start_or_phase_status(
    tmp_path, monkeypatch, existing_phase_one, error
):
    project, directory = existing_phase_one
    save_identity_snapshot(directory, project)
    attempts = []

    def fail(*args, **kwargs):
        attempts.append(args)
        raise error("simulated review failure")

    monkeypatch.setattr(auto_items, "record_resolution", fail)
    server = build_server(project.slug, base=tmp_path)
    assert len(attempts) == 1
    status = call_server_tool(server, "phase_status")
    assert len(attempts) == 2
    assert "Required progress: 0/7" in status
    assert "simulated review failure" not in status
    assert not read_logbook(directory).by_type("item_reviewed")
