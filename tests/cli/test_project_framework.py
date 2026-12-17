"""Setting a saved project's framework through the CLI (ticket 01 of the audit restart)."""

import io
import sys
from datetime import UTC, datetime

import pytest

from drystone.cli.main import main
from drystone.logbook.store import append
from drystone.project.session import session_lock
from drystone.project.store import create_project, load_project, projects_dir
from tests.project.test_project_store import make_project

PCI = "PCI DSS v4.0.1"


def run_cli(monkeypatch, *args):
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    code = main(list(args), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def framework_of(slug="acme", base=None):
    return load_project(slug, base=base).framework


def test_sets_supported_framework_and_back_to_none(monkeypatch):
    create_project(make_project())

    assert run_cli(monkeypatch, "project", "framework", "acme", PCI) == (
        0,
        f"Framework set to {PCI}.\n",
        "",
    )
    assert framework_of() == PCI

    assert run_cli(monkeypatch, "project", "framework", "acme", "none") == (
        0,
        "Framework set to none.\n",
        "",
    )
    assert framework_of() == "none"


def test_confirms_in_the_project_language(monkeypatch):
    create_project(make_project(language="es"))

    code, out, err = run_cli(monkeypatch, "project", "framework", "acme", PCI)

    assert code == 0 and not err
    assert out == f"Marco normativo establecido en {PCI}.\n"


def test_rejects_unsupported_framework_without_changing_project(monkeypatch):
    create_project(make_project())
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))

    with pytest.raises(SystemExit) as exc:
        main(["project", "framework", "acme", "PCI DSS v3.2.1"])

    assert exc.value.code == 2
    assert framework_of() == "none"


def test_refuses_when_reference_file_is_in_the_references_folder(monkeypatch):
    directory = create_project(make_project())
    folder = directory / "framework_references"
    folder.mkdir()
    (folder / "phase-1.json").write_text("{}", encoding="utf-8")

    code, out, err = run_cli(monkeypatch, "project", "framework", "acme", PCI)

    assert code == 1 and not out
    assert "audit restart" in err
    assert framework_of() == "none"


def test_refuses_when_a_reference_load_is_in_the_logbook(monkeypatch):
    directory = create_project(make_project())
    append(
        directory,
        {
            "type": "framework_reference_loaded",
            "phase_id": "phase-1",
            "framework": "PCI DSS",
            "version": "v4.0.1",
            "source_hash": "0" * 64,
            "loaded_at": datetime(2026, 1, 1, tzinfo=UTC),
        },
    )

    code, out, err = run_cli(monkeypatch, "project", "framework", "acme", PCI)

    assert code == 1 and not out
    assert "audit restart" in err
    assert framework_of() == "none"


def test_refuses_while_an_audit_session_is_open(monkeypatch):
    directory = create_project(make_project())

    with session_lock(directory):
        code, out, err = run_cli(monkeypatch, "project", "framework", "acme", PCI)

    assert code == 1 and not out
    assert "Project is in use" in err
    assert framework_of() == "none"


@pytest.mark.parametrize("slug", ["..", "../outside", "nested/escape", ".", ""])
def test_refuses_path_like_names(monkeypatch, slug):
    create_project(make_project())

    code, out, err = run_cli(monkeypatch, "project", "framework", slug, PCI)

    assert code == 1 and not out
    assert "Invalid project name" in err
    assert framework_of() == "none"


def test_refuses_missing_project_and_regular_file(monkeypatch):
    create_project(make_project("other"))
    regular = projects_dir() / "regular"
    regular.touch()
    for slug in ("absent", regular.name):
        code, out, err = run_cli(monkeypatch, "project", "framework", slug, PCI)
        assert code == 1 and not out
        assert "Project not found" in err
    assert regular.is_file()
    assert framework_of("other") == "none"


def test_refuses_symlinked_project_and_projects_directory(monkeypatch, tmp_path):
    outside = create_project(make_project(), base=tmp_path / "outside")
    root = projects_dir()
    root.mkdir(parents=True)
    symlink = root / outside.name
    symlink.symlink_to(outside, target_is_directory=True)

    code, out, err = run_cli(monkeypatch, "project", "framework", outside.name, PCI)
    assert code == 1 and not out
    assert "project directory must not be a symlink" in err
    assert framework_of(outside.name, tmp_path / "outside") == "none"

    symlink.unlink()
    root.rmdir()
    root.symlink_to(outside.parent, target_is_directory=True)
    code, out, err = run_cli(monkeypatch, "project", "framework", outside.name, PCI)
    assert code == 1 and not out
    assert "projects directory must not be a symlink" in err
    assert framework_of(outside.name, tmp_path / "outside") == "none"


def test_refuses_unreadable_metadata(monkeypatch):
    directory = create_project(make_project())
    metadata = directory / "project.json"
    metadata.write_text("{", encoding="utf-8")

    code, out, err = run_cli(monkeypatch, "project", "framework", "acme", PCI)

    assert code == 1 and not out
    assert "Could not read the saved project metadata" in err
    assert metadata.read_text(encoding="utf-8") == "{"


def test_refuses_symlinked_session_lock(monkeypatch, tmp_path):
    directory = create_project(make_project())
    outside = tmp_path / "outside"
    outside.write_text("keep", encoding="utf-8")
    lock_file = directory / ".session.lock"
    lock_file.symlink_to(outside)

    code, out, err = run_cli(monkeypatch, "project", "framework", "acme", PCI)

    assert code == 1 and not out
    assert "Could not safely change the framework" in err
    assert lock_file.is_symlink() and outside.read_text(encoding="utf-8") == "keep"
    assert framework_of() == "none"
