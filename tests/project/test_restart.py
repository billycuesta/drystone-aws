"""Audit restart read back through the project store and logbook readers."""

import pytest

from drystone.logbook.store import append, read_logbook
from drystone.project.models import ProjectModel
from drystone.project.restart import KEPT_NAMES, perform, plan
from drystone.project.store import create_project, load_project
from tests.project.test_project_store import make_project


def _snapshot(directory, name):
    (directory / "snapshots" / name).mkdir(parents=True, exist_ok=True)
    return append(directory, {"type": "snapshot_collected", "snapshot": name, "kind": "full"})


def _worked_project(base=None):
    project = ProjectModel(
        **(make_project().model_dump() | {"active_phase": "phase-4", "active_item": "4.2"})
    )
    directory = create_project(project, base=base)
    _snapshot(directory, "full-one")
    append(directory, {"type": "phase_started", "phase_id": "phase-4"})
    (directory / "reports").mkdir()
    (directory / "reports" / "report.html").write_text("<html></html>", encoding="utf-8")
    (directory / "framework_references").mkdir()
    (directory / "framework_references" / "phase-4.json").write_text("{}", encoding="utf-8")
    (directory / "ui_state.json").write_text("{}", encoding="utf-8")
    return directory


def test_restart_keeps_alias_and_launcher_files_unchanged(tmp_path):
    directory = _worked_project(base=tmp_path)
    kept = {
        "account-aliases.json": b'["123456789012"]\n',
        ".account-aliases.lock": b"",
        ".account-alias-manager": b'{"next": 2}\n',
        ".drystone-mcp.json": b'{"project": "acme"}\n',
    }
    for name, content in kept.items():
        (directory / name).write_bytes(content)

    target = perform(directory, slug="acme", base=tmp_path, name="restart-20260101T000000000001Z")

    for name, content in kept.items():
        assert (directory / name).read_bytes() == content
        assert not (target / name).exists()


def _archive_names(directory):
    return sorted(path.name for path in (directory / "archive").iterdir())


def test_restart_clears_phase_and_keeps_snapshots_and_capture_entries(tmp_path):
    directory = _worked_project(base=tmp_path)
    before = read_logbook(directory).entries
    counts = plan(directory)
    assert (counts.archived_entries, counts.reports) == (1, 1)

    name = "restart-20260101T000000000001Z"
    target = perform(directory, slug="acme", base=tmp_path, name=name)

    assert target == directory / "archive" / name
    project = load_project("acme", base=tmp_path)
    assert (project.active_phase, project.active_item) == (None, None)
    assert project.name == "Acme"

    view = read_logbook(directory)
    assert view.problems == ()
    assert [entry.type for entry in view.entries] == ["snapshot_collected", "audit_restarted"]
    assert view.entries[0] == before[0]
    assert view.entries[1].archive == name
    assert view.by_type("phase_started") == ()
    assert view.by_type("framework_reference_loaded") == ()

    assert (directory / "snapshots" / "full-one").is_dir()
    assert not (directory / "reports").exists()
    assert not (directory / "framework_references").exists()
    assert (target / "reports" / "report.html").is_file()
    assert (target / "framework_references" / "phase-4.json").is_file()
    assert (target / "ui_state.json").is_file()
    assert (target / "logbook.jsonl").is_file()
    remaining = {path.name for path in directory.iterdir()}
    assert remaining <= KEPT_NAMES | {"archive", "logbook.jsonl"}


def test_restart_keeps_scope_decisions_in_order_and_archives_the_full_logbook(tmp_path):
    from drystone.cli.project_snapshot import record_scope_decision

    directory = _worked_project(base=tmp_path)
    project = load_project("acme", base=tmp_path)
    project = record_scope_decision(project, ("us-east-1",), ("us-east-1",), base=tmp_path)
    _snapshot(directory, "full-two")
    record_scope_decision(project, ("us-east-1",), ("us-west-2",), base=tmp_path)
    before = read_logbook(directory).entries
    original = (directory / "logbook.jsonl").read_bytes()

    counts = plan(directory)
    assert (counts.archived_entries, counts.reports, counts.kept_scope_decisions) == (1, 1, 2)

    name = "restart-20260101T000000000001Z"
    target = perform(directory, slug="acme", base=tmp_path, name=name)

    view = read_logbook(directory)
    assert view.problems == ()
    assert view.entries[:-1] == (before[0], before[2], before[3], before[4])
    assert view.entries[-1].type == "audit_restarted"
    assert view.entries[-1].archive == name
    assert (target / "logbook.jsonl").read_bytes() == original
    assert load_project("acme", base=tmp_path).regions == ("us-west-2",)


def test_each_restart_gets_its_own_archive_and_keeps_earlier_captures(tmp_path):
    directory = _worked_project(base=tmp_path)
    first = perform(directory, slug="acme", base=tmp_path, name="restart-20260101T000000000001Z")
    _snapshot(directory, "full-two")
    second = perform(directory, slug="acme", base=tmp_path, name="restart-20260101T000000000002Z")

    assert first.is_dir() and second.is_dir()
    assert _archive_names(directory) == [
        "restart-20260101T000000000001Z",
        "restart-20260101T000000000002Z",
    ]
    view = read_logbook(directory)
    # Only capture records survive a restart; the earlier restart marker is archived with it.
    assert [entry.type for entry in view.entries] == [
        "snapshot_collected",
        "snapshot_collected",
        "audit_restarted",
    ]
    assert view.entries[-1].archive == "restart-20260101T000000000002Z"


def test_restart_refuses_existing_archive_name_without_changes(tmp_path):
    directory = _worked_project(base=tmp_path)
    perform(directory, slug="acme", base=tmp_path, name="restart-20260101T000000000001Z")
    before = sorted(path.name for path in directory.iterdir())

    with pytest.raises(ValueError, match="already exists"):
        perform(directory, slug="acme", base=tmp_path, name="restart-20260101T000000000001Z")
    assert sorted(path.name for path in directory.iterdir()) == before


def test_restart_refuses_damaged_logbook_without_changes(tmp_path):
    directory = _worked_project(base=tmp_path)
    with (directory / "logbook.jsonl").open("a", encoding="utf-8") as stream:
        stream.write("{not json\n")
    before = sorted(path.name for path in directory.iterdir())

    with pytest.raises(ValueError, match="unreadable"):
        plan(directory)
    assert sorted(path.name for path in directory.iterdir()) == before
