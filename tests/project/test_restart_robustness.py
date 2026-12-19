"""Audit restart robustness: all-or-nothing switch, repeatable archives, and an archive that
no project reader or snapshot export ever sees."""

import io
import tarfile
from pathlib import Path

import pytest

import drystone.cli.projects as cli_projects
import drystone.project.restart as restart_module
from drystone.logbook.store import append, read_logbook
from drystone.project.models import ProjectModel
from drystone.project.restart import RestartError, RestartRollbackError, perform, plan
from drystone.project.snapshots import list_snapshots
from drystone.project.store import create_project, load_project
from drystone.project.transfer import export
from drystone.report import service as report_service
from drystone.report import store as report_store
from tests.project.test_project_store import make_project
from tests.project.test_snapshot_transfer import FakeCipher, capture

ARCHIVE = "restart-20260101T000000000001Z"


def worked_project(base):
    project = ProjectModel(
        **(make_project().model_dump() | {"active_phase": "phase-4", "active_item": "4.2"})
    )
    directory = create_project(project, base=base)
    capture(directory, "inventory", "inventory")
    capture(directory, "full", "full", inventory_snapshot="inventory")
    append(directory, {"type": "phase_started", "phase_id": "phase-4"})
    (directory / "reports").mkdir()
    (directory / "reports" / "old.html").write_text("<html>old</html>", encoding="utf-8")
    (directory / "framework_references").mkdir()
    (directory / "framework_references" / "phase-4.json").write_text("{}", encoding="utf-8")
    return directory


def state(directory):
    """Everything that is project state; the session lock is created on first use."""
    paths = (path.relative_to(directory) for path in directory.rglob("*"))
    return sorted(
        (str(path), path.read_bytes() if path.is_file() else None)
        for path in paths
        if path.name != ".session.lock"
    )


# --- all or nothing -----------------------------------------------------------------------


@pytest.mark.parametrize("seam", ["move", "logbook", "append", "metadata", "switch"])
def test_failure_before_the_switch_leaves_the_project_exactly_as_before(
    tmp_path, monkeypatch, seam
):
    directory = worked_project(tmp_path)
    before = state(directory)

    if seam == "move":
        real_rename = Path.rename

        def failing_rename(self, target):
            if self.name == "reports":
                raise OSError("injected move failure")
            return real_rename(self, target)

        monkeypatch.setattr(Path, "rename", failing_rename)
    elif seam == "logbook":
        monkeypatch.setattr(restart_module, "atomic_write_text", _raise_oserror)
    elif seam == "append":
        monkeypatch.setattr(restart_module, "append", _raise_oserror)
    elif seam == "metadata":
        monkeypatch.setattr(restart_module, "load_project", _raise_oserror)
    else:
        monkeypatch.setattr(restart_module, "save_project", _raise_oserror)

    with pytest.raises(RestartError):
        perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)

    monkeypatch.undo()
    assert state(directory) == before
    assert not (directory / "archive").exists()


@pytest.mark.parametrize("seam", ["move_logbook", "save_project"])
def test_restart_failure_restores_project_with_scope_decision(tmp_path, monkeypatch, seam):
    directory = worked_project(tmp_path)
    append(
        directory,
        {
            "type": "scope_decision",
            "text": "Confirmed regions: us-east-1.",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    before = state(directory)

    if seam == "move_logbook":
        real_rename = Path.rename

        def failing_rename(self, target):
            if self == directory / "logbook.jsonl":
                raise OSError("injected logbook move failure")
            return real_rename(self, target)

        monkeypatch.setattr(Path, "rename", failing_rename)
    else:
        monkeypatch.setattr(restart_module, "save_project", _raise_oserror)

    with pytest.raises(RestartError, match="injected"):
        perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)

    assert state(directory) == before


def test_failure_after_the_switch_is_impossible_to_report_as_unchanged(tmp_path, monkeypatch):
    """The switch is the last write: once project.json is saved, the restart is complete."""
    directory = worked_project(tmp_path)
    real_save = restart_module.save_project

    def save_then_check(*args, **kwargs):
        real_save(*args, **kwargs)
        assert plan(directory).reports == 0  # the restarted state is already on disk

    monkeypatch.setattr(restart_module, "save_project", save_then_check)
    target = perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)

    assert (target / "reports" / "old.html").is_file()
    assert load_project("acme", base=tmp_path).active_phase is None


def test_rollback_failure_is_reported_with_the_archive_location(tmp_path, monkeypatch):
    directory = worked_project(tmp_path)
    real_rename = Path.rename

    def failing_undo(self, target):
        if self.parent.name.startswith("restart-"):
            raise OSError("injected undo failure")
        return real_rename(self, target)

    monkeypatch.setattr(restart_module, "save_project", _raise_oserror)
    monkeypatch.setattr(Path, "rename", failing_undo)
    with pytest.raises(RestartRollbackError) as exc:
        perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)
    assert exc.value.archive == directory / "archive" / ARCHIVE


# --- repeatable -----------------------------------------------------------------------------


def test_second_restart_gets_a_distinct_archive_and_keeps_the_first(tmp_path):
    directory = worked_project(tmp_path)
    first = perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)
    (directory / "reports").mkdir()
    (directory / "reports" / "second.html").write_text("<html>2</html>", encoding="utf-8")

    second = perform(directory, slug="acme", base=tmp_path, name="restart-20260101T000000000002Z")

    assert first != second
    assert (first / "reports" / "old.html").is_file()
    assert (second / "reports" / "second.html").is_file()
    types = [entry.type for entry in read_logbook(directory).entries]
    assert types.count("audit_restarted") == 1
    assert read_logbook(directory).entries[-1].archive == second.name


# --- the archive is invisible to every reader -------------------------------------------------


def _plant_decoys(directory):
    """Put look-alike project state inside the archive; readers must still ignore it."""
    archive = directory / "archive" / ARCHIVE
    (archive / "reports").mkdir(parents=True, exist_ok=True)
    (archive / "reports" / "decoy.html").write_text("<html>decoy</html>", encoding="utf-8")
    (archive / "snapshots" / "ghost").mkdir(parents=True)
    (archive / "snapshots" / "ghost" / "manifest.json").write_text("{}", encoding="utf-8")


def test_archive_is_ignored_by_snapshot_listing_and_logbook(tmp_path):
    directory = worked_project(tmp_path)
    perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)
    _plant_decoys(directory)

    assert sorted(item.name for item in list_snapshots(directory)) == ["full", "inventory"]
    assert "ghost" not in {getattr(e, "snapshot", None) for e in read_logbook(directory).entries}
    assert plan(directory).reports == 0


def test_archive_is_ignored_by_report_listing_and_open_latest(tmp_path, monkeypatch):
    directory = worked_project(tmp_path)
    perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)
    _plant_decoys(directory)

    assert report_service.list_reports("acme", tmp_path) == ()

    opened = []
    monkeypatch.setattr(report_store, "launch", lambda path: opened.append(path) or True)
    with pytest.raises(Exception, match="no reports"):
        cli_projects.open_reports("acme", True, io.StringIO(), tmp_path)
    assert opened == []

    fresh = directory / "reports" / "fresh.html"
    fresh.parent.mkdir(exist_ok=True)
    fresh.write_text("<html>fresh</html>", encoding="utf-8")
    cli_projects.open_reports("acme", True, io.StringIO(), tmp_path)
    assert opened == [fresh.absolute()]
    assert [item.name for item in report_service.list_reports("acme", tmp_path)] == ["fresh.html"]


def test_snapshot_export_after_restart_carries_only_evidence(tmp_path):
    directory = worked_project(tmp_path)
    perform(directory, slug="acme", base=tmp_path, name=ARCHIVE)
    _plant_decoys(directory)
    destination = tmp_path / "export.tar"

    export(directory, destination=destination, cipher=FakeCipher())

    with tarfile.open(destination) as archive:
        names = archive.getnames()
    assert names and not any(
        "archive" in name or "ghost" in name or "decoy" in name or "reports" in name
        for name in names
    )
    assert any(name.startswith("snapshots/full") or "full" in name for name in names)


def _raise_oserror(*args, **kwargs):
    raise OSError("injected failure")
