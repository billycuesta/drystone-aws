"""Project management through the CLI, including an actual stdio MCP session."""

import io
import json
import select
import subprocess
import sys
from datetime import UTC, datetime

import pytest
from mcp.server.mcpserver import MCPServer
from mcp.types import ElicitResult

from drystone.ai.config import AIConfig, save_config
from drystone.cli import actions
from drystone.cli.main import main
from drystone.logbook.store import append
from drystone.mcp.launcher import build_launch
from drystone.project.store import create_project, projects_dir
from tests.cli.support import FakeSession
from tests.mcp.test_confirm import call_text
from tests.project.test_project_store import make_project


def run_cli(monkeypatch, *args, reply=""):
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(reply))
    code = main(list(args), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_list_orders_projects_and_does_not_disclose_account_ids(monkeypatch):
    older = make_project("older", name="Older", language="es")
    newer = make_project("newer", name="Newer", last_opened_at=datetime(2026, 1, 1, tzinfo=UTC))
    create_project(older)
    snapshots = create_project(newer) / "snapshots"
    snapshots.mkdir()
    (snapshots / "full").mkdir()
    (snapshots / "complement").mkdir()
    (snapshots / "not-a-snapshot.txt").touch()
    invalid = create_project(make_project("invalid"))
    (invalid / "project.json").write_text(newer.account_id, encoding="utf-8")
    identifier = older.account_id
    create_project(
        make_project(
            "redacted",
            name=f"Example {identifier}\nname",
            last_opened_at=datetime(2024, 1, 1, tzinfo=UTC),
        )
    )
    dangling = create_project(make_project("unreadable")) / "project.json"
    dangling.unlink()
    dangling.symlink_to(dangling.with_suffix(".missing"))
    save_config(AIConfig(language="en"))

    code, out, err = run_cli(monkeypatch, "project", "list")

    assert code == 0 and not err
    assert out.splitlines() == [
        "Name (slug)\tLast opened (UTC)\tLanguage\tSnapshots",
        "Newer (newer)\t2026-01-01\ten\t2",
        "Older (older)\t2025-01-01\tes\t0",
        "Example [redacted] name (redacted)\t2024-01-01\ten\t0",
        "Unreadable projects:",
        "- invalid",
        "- unreadable",
    ]
    assert identifier not in out + err


def test_list_empty_uses_configured_language(monkeypatch):
    save_config(AIConfig(language="es"))
    assert run_cli(monkeypatch, "project", "list") == (0, "No hay proyectos guardados.\n", "")


@pytest.mark.parametrize("reply", ["another\n", "ACME\n", "acme \n", "", "acme"])
def test_delete_requires_exact_confirmation_and_refuses_eof(monkeypatch, reply):
    directory = create_project(make_project())
    code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply=reply)

    assert code == 1 and "Deletion aborted" in err
    assert "Type the project slug exactly (acme)" in out
    assert (directory / "project.json").is_file()


def test_delete_prints_counts_and_removes_confirmed_project_only(monkeypatch):
    directory = create_project(make_project(language="es"))
    other = create_project(make_project("other"))
    (directory / "snapshots" / "first").mkdir(parents=True)
    (directory / "snapshots" / "second").mkdir()
    append(directory, {"type": "phase_started", "phase_id": "phase-1"})

    code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")

    assert code == 0 and not err
    assert "capturas perdidas: 2; entradas del diario de auditoría perdidas: 1" in out
    assert out.index("drystone snapshot export") < out.index("Escribe el identificador exacto")
    assert "Proyecto eliminado." in out
    assert not directory.exists()
    assert (other / "project.json").is_file()


def test_delete_rejects_yes_flag(capsys):
    directory = create_project(make_project())
    with pytest.raises(SystemExit) as exc:
        main(["project", "delete", "acme", "--yes"])
    assert exc.value.code == 2
    assert "unrecognized arguments: --yes" in capsys.readouterr().err
    assert (directory / "project.json").is_file()


@pytest.mark.parametrize("slug", ["..", "../outside", "nested/escape", ".", ""])
def test_delete_refuses_path_like_names(monkeypatch, slug):
    directory = create_project(make_project())
    outside = create_project(make_project("outside"), base=projects_dir().parent)
    code, out, err = run_cli(monkeypatch, "project", "delete", slug, reply=slug + "\n")
    assert code == 1 and not out
    assert "Invalid project name" in err
    assert directory.exists() and outside.exists()


def test_delete_refuses_missing_project_and_regular_file(monkeypatch):
    create_project(make_project("other"))
    regular = projects_dir() / "regular"
    regular.touch()
    for slug in ("absent", regular.name):
        code, out, err = run_cli(monkeypatch, "project", "delete", slug, reply=slug + "\n")
        assert code == 1 and not out
        assert "Project not found" in err
    assert regular.is_file()


def test_delete_refuses_symlinked_project_and_projects_directory(monkeypatch, tmp_path):
    outside = create_project(make_project(), base=tmp_path / "outside")
    root = projects_dir()
    root.mkdir(parents=True)
    symlink = root / outside.name
    symlink.symlink_to(outside, target_is_directory=True)

    code, out, err = run_cli(monkeypatch, "project", "delete", outside.name, reply="acme\n")
    assert code == 1 and not out
    assert "project directory must not be a symlink" in err
    assert symlink.is_symlink() and outside.exists()

    symlink.unlink()
    root.rmdir()
    root.symlink_to(outside.parent, target_is_directory=True)
    code, out, err = run_cli(monkeypatch, "project", "delete", outside.name, reply="acme\n")
    assert code == 1 and not out
    assert "projects directory must not be a symlink" in err
    assert root.is_symlink() and outside.exists()


def test_delete_refuses_unreadable_metadata_and_symlinked_lock(monkeypatch, tmp_path):
    directory = create_project(make_project())
    metadata = directory / "project.json"
    metadata.write_text("{", encoding="utf-8")
    code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")
    assert code == 1 and not out
    assert "Could not read the saved project metadata" in err
    assert metadata.is_file()

    outside = tmp_path / "outside"
    outside.write_text("keep", encoding="utf-8")
    lock_file = directory / ".session.lock"
    lock_file.unlink()
    lock_file.symlink_to(outside)
    code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")
    assert code == 1 and not out
    assert "Could not safely delete" in err
    assert lock_file.is_symlink() and outside.read_text(encoding="utf-8") == "keep"


def test_delete_refuses_directory_replaced_at_confirmation(monkeypatch):
    directory = create_project(make_project())
    moved = directory.with_name("moved")

    class ReplacingInput(io.StringIO):
        def readline(self):
            directory.rename(moved)
            create_project(make_project())
            return "acme\n"

    monkeypatch.setattr(sys, "stdin", ReplacingInput())
    err = io.StringIO()
    assert main(["project", "delete", "acme"], out=io.StringIO(), err=err) == 1
    assert "Could not safely delete" in err.getvalue()
    assert (directory / "project.json").exists() and (moved / "project.json").exists()


def test_delete_removes_pending_mcp_config_of_the_deleted_project_only(monkeypatch):
    projects_dir().mkdir(parents=True, exist_ok=True)
    own = build_launch("Acme", new=True).config_path
    other = build_launch("Other", new=True).config_path
    own.write_text("{}\n", encoding="utf-8")
    other.write_text("{}\n", encoding="utf-8")
    directory = create_project(make_project())
    (directory / ".drystone-mcp.json").write_text("{}\n", encoding="utf-8")

    code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")

    assert code == 0 and not err
    assert not own.exists() and not directory.exists()
    assert other.is_file()


@pytest.mark.parametrize("pending_args", [[], ["--pending"]], ids=["saved", "pending-with-project"])
def test_running_mcp_session_blocks_delete_until_killed(monkeypatch, pending_args):
    directory = create_project(make_project())
    with subprocess.Popen(
        [sys.executable, "-m", "drystone", "mcp", "--project", "acme", *pending_args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        try:
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"},
                },
            }
            process.stdin.write(json.dumps(request).encode() + b"\n")
            process.stdin.flush()
            assert select.select([process.stdout], [], [], 20)[0], "MCP did not respond"
            response = process.stdout.readline()
            assert response, process.stderr.read().decode()
            assert json.loads(response)["result"]["serverInfo"]["name"] == "drystone"
            assert (directory / ".session.lock").is_file()

            code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")
            assert code == 1 and not out
            assert "Project is in use" in err
            assert directory.exists()
        finally:
            process.kill()
            process.wait(timeout=10)

    code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")
    assert code == 0 and not err
    assert "Project deleted" in out and not directory.exists()


def test_pending_session_locks_project_as_soon_as_it_is_created(monkeypatch):
    monkeypatch.setattr(actions, "available_profiles", lambda: ["audit"])
    monkeypatch.setattr(actions, "boto3_session", FakeSession)
    directory = projects_dir() / "acme"

    async def accept(ctx, params):
        assert not directory.exists()
        return ElicitResult(action="accept", content={"decision": "accept"})

    def fake_run(server, *, transport):
        assert transport == "stdio" and not directory.exists()
        assert call_text(server, "project_create", {"profile": "audit"}, callback=accept) == (
            "Project created."
        )
        code, out, err = run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")
        assert code == 1 and not out
        assert "Project is in use" in err

    monkeypatch.setattr(MCPServer, "run", fake_run)
    code, out, err = run_cli(monkeypatch, "mcp", "--pending", "--project", "acme")
    assert code == 0 and not out and not err
    assert run_cli(monkeypatch, "project", "delete", "acme", reply="acme\n")[0] == 0
    assert not directory.exists()
