"""Audit restart through the CLI: confirmation, refusals, messages and what lands on disk."""

import io
import sys
from pathlib import Path

import pytest

import drystone.project.restart as restart_module
from drystone.ai.config import AIConfig, save_config
from drystone.cli.main import main
from drystone.logbook.store import append
from drystone.project.models import ProjectModel
from drystone.project.session import session_lock
from drystone.project.store import create_project, load_project, projects_dir
from tests.project.test_project_store import make_project


def run_cli(monkeypatch, *args, reply=""):
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(reply))
    code = main(list(args), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def worked_project(slug="acme", language=None, framework="none"):
    values = {"active_phase": "phase-4", "active_item": "4.2", "framework": framework}
    project = ProjectModel(**(make_project(slug, language=language).model_dump() | values))
    directory = create_project(project)
    (directory / "snapshots" / "full-one").mkdir(parents=True)
    append(directory, {"type": "snapshot_collected", "snapshot": "full-one", "kind": "full"})
    append(directory, {"type": "phase_started", "phase_id": "phase-4"})
    (directory / "reports").mkdir()
    (directory / "reports" / "report.html").write_text("<html></html>", encoding="utf-8")
    return directory


def tree(directory):
    # The session lock file is created on first use, so it is not part of the project state.
    paths = (path.relative_to(directory) for path in directory.rglob("*"))
    return sorted(str(path) for path in paths if path.name != ".session.lock")


def test_restart_prints_counts_archives_work_and_hints_framework(monkeypatch):
    directory = worked_project()

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 0 and not err
    assert out.index("snapshots kept: 1") != -1
    assert "logbook entries archived: 1; reports archived: 1" in out
    assert out.index("Kept:") < out.index("Type the project slug exactly (acme)")
    archives = list((directory / "archive").iterdir())
    assert len(archives) == 1
    assert f"Audit restart complete. Previous work archived in {archives[0]}." in out
    assert 'drystone project framework acme "PCI DSS v4.0.1"' in out
    project = load_project("acme")
    assert (project.active_phase, project.active_item) == (None, None)
    assert (archives[0] / "reports" / "report.html").is_file()
    assert not (directory / "reports").exists()


@pytest.mark.parametrize(
    ("decision_count", "language", "summary"),
    [
        (0, None, "scope decisions kept: 0; logbook entries archived: 1"),
        (2, None, "scope decisions kept: 2; logbook entries archived: 1"),
        (
            2,
            "es",
            "decisiones de alcance conservadas: 2; entradas del diario de auditoría archivadas: 1",
        ),
    ],
)
def test_restart_summary_counts_scope_decisions(monkeypatch, decision_count, language, summary):
    directory = worked_project(language=language)
    for _ in range(decision_count):
        append(
            directory,
            {
                "type": "scope_decision",
                "text": "Confirmed regions: us-east-1.",
                "origin": "auditor",
                "confirmed_by_auditor": True,
            },
        )

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 0 and not err
    assert summary in out


def test_restart_without_framework_none_has_no_hint(monkeypatch):
    worked_project(framework="PCI DSS v4.0.1")

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 0 and not err
    assert "drystone project framework" not in out


def test_restart_messages_follow_project_language(monkeypatch):
    worked_project(language="es")

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 0 and not err
    assert "capturas conservadas: 1" in out
    assert "Escribe el identificador exacto del proyecto (acme)" in out
    assert "Reinicio de la auditoría completado. El trabajo anterior está archivado en" in out
    assert "drystone project framework acme" in out


@pytest.mark.parametrize("reply", ["another\n", "ACME\n", "acme \n", "", "acme"])
def test_restart_aborts_without_changing_anything(monkeypatch, reply):
    directory = worked_project()
    before = tree(directory)

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply=reply)

    assert code == 1 and "Audit restart aborted; nothing was changed." in err
    assert tree(directory) == before


def test_restart_rejects_yes_flag(capsys):
    directory = worked_project()
    with pytest.raises(SystemExit) as exc:
        main(["project", "restart", "acme", "--yes"])
    assert exc.value.code == 2
    assert "unrecognized arguments: --yes" in capsys.readouterr().err
    assert not (directory / "archive").exists()


@pytest.mark.parametrize("slug", ["..", "../outside", "nested/escape", ".", ""])
def test_restart_refuses_path_like_names(monkeypatch, slug):
    directory = worked_project()
    code, out, err = run_cli(monkeypatch, "project", "restart", slug, reply=slug + "\n")
    assert code == 1 and not out
    assert "Invalid project name" in err
    assert not (directory / "archive").exists()


def test_restart_refuses_missing_project(monkeypatch):
    worked_project()
    code, out, err = run_cli(monkeypatch, "project", "restart", "absent", reply="absent\n")
    assert code == 1 and not out
    assert "Project not found" in err


def test_restart_refuses_while_a_session_is_open(monkeypatch):
    directory = worked_project()
    before = tree(directory)
    with session_lock(directory):
        code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")
    assert code == 1 and not out
    assert "Project is in use" in err
    assert tree(directory) == before


def test_restart_refuses_symlinked_project(monkeypatch, tmp_path):
    outside = create_project(make_project(), base=tmp_path / "outside")
    root = projects_dir()
    root.mkdir(parents=True)
    (root / outside.name).symlink_to(outside, target_is_directory=True)

    code, out, err = run_cli(monkeypatch, "project", "restart", outside.name, reply="acme\n")

    assert code == 1 and not out
    assert "project directory must not be a symlink" in err
    assert not (outside / "archive").exists()


def test_restart_refuses_unreadable_metadata(monkeypatch):
    directory = worked_project()
    (directory / "project.json").write_text("{", encoding="utf-8")
    before = tree(directory)

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 1 and not out
    assert "Could not read the saved project metadata; nothing was changed." in err
    assert tree(directory) == before


def test_restart_refuses_damaged_logbook_without_changes(monkeypatch):
    directory = worked_project()
    with (directory / "logbook.jsonl").open("a", encoding="utf-8") as stream:
        stream.write("{not json\n")
    before = tree(directory)

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 1
    assert "Could not safely restart the audit; nothing was changed." in err
    assert tree(directory) == before


def test_restart_refuses_directory_replaced_at_confirmation(monkeypatch):
    directory = worked_project()
    moved = directory.with_name("moved")

    class ReplacingInput(io.StringIO):
        def readline(self):
            directory.rename(moved)
            create_project(make_project())
            return "acme\n"

    monkeypatch.setattr(sys, "stdin", ReplacingInput())
    err = io.StringIO()
    assert main(["project", "restart", "acme"], out=io.StringIO(), err=err) == 1
    assert "Could not safely restart" in err.getvalue()
    assert not (moved / "archive").exists()
    assert (moved / "snapshots" / "full-one").is_dir()


def test_failed_restart_is_undone_and_leaves_the_project_as_before(monkeypatch):
    directory = worked_project()
    before = tree(directory)
    original_logbook = (directory / "logbook.jsonl").read_bytes()

    def failing_save(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(restart_module, "save_project", failing_save)
    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 1
    assert "Could not safely restart the audit; nothing was changed." in err
    assert tree(directory) == before
    assert (directory / "logbook.jsonl").read_bytes() == original_logbook
    assert load_project("acme").active_phase == "phase-4"


def test_restart_help_lists_the_command():
    text = main.__globals__["build_parser"]().format_help()
    assert "drystone project restart <project>" in text


def test_second_restart_with_the_same_archive_name_is_refused_and_keeps_the_first(
    monkeypatch,
):
    import drystone.cli.projects as cli_projects

    directory = worked_project()
    monkeypatch.setattr(
        cli_projects, "restart_archive_name", lambda now: "restart-20260101T000000000001Z"
    )
    first_run = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")
    assert first_run[0] == 0, first_run
    first = directory / "archive" / "restart-20260101T000000000001Z"
    (directory / "reports").mkdir()
    (directory / "reports" / "later.html").write_text("<html></html>", encoding="utf-8")
    kept = tree(first)

    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 1
    assert "Could not safely restart the audit; nothing was changed." in err
    assert tree(first) == kept
    assert (directory / "reports" / "later.html").is_file()


@pytest.mark.parametrize(
    ("language", "phrase"),
    [
        (None, "could not be fully undone; previous work is in "),
        ("es", "no se pudo deshacer por completo; el trabajo anterior está en "),
    ],
)
def test_rollback_failure_names_the_archive(monkeypatch, language, phrase):
    directory = worked_project(language=language)
    real_rename = Path.rename

    def failing_undo(self, target):
        if self.parent.name.startswith("restart-"):
            raise OSError("injected undo failure")
        return real_rename(self, target)

    def failing_save(*args, **kwargs):
        raise OSError("injected switch failure")

    monkeypatch.setattr(restart_module, "save_project", failing_save)
    monkeypatch.setattr(Path, "rename", failing_undo)
    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 1
    assert phrase in err
    assert str(directory / "archive") in err


def test_success_is_reported_even_if_the_project_moves_after_the_switch(monkeypatch):
    import drystone.cli.projects as cli_projects

    directory = worked_project()
    real_perform = cli_projects.perform_restart

    def perform_then_move_away(*args, **kwargs):
        target = real_perform(*args, **kwargs)
        directory.rename(directory.with_name("moved-after-switch"))
        return target

    monkeypatch.setattr(cli_projects, "perform_restart", perform_then_move_away)
    code, out, err = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")

    assert code == 0 and not err
    assert "Audit restart complete. Previous work archived in" in out
    assert "nothing was changed" not in out + err


def test_framework_hint_is_the_exact_command_in_each_language(monkeypatch):
    worked_project()
    code, out, _ = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")
    assert code == 0
    assert out.splitlines()[-1] == (
        "The framework is none: to use framework references, run "
        'drystone project framework acme "PCI DSS v4.0.1".'
    )

    save_config(AIConfig(language="es"))
    code, out, _ = run_cli(monkeypatch, "project", "restart", "acme", reply="acme\n")
    assert code == 0
    assert out.splitlines()[-1] == (
        "El marco normativo es none: para usar referencias normativas, ejecuta "
        'drystone project framework acme "PCI DSS v4.0.1".'
    )
