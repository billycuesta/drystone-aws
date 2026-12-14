import json
import os
import sys
from pathlib import Path

import pytest

import drystone
from drystone.cli.main import main
from drystone.mcp.launcher import build_launch
from drystone.phases.progress import start_phase
from drystone.project.store import ProjectError, create_project
from tests.mcp.test_auto_items import save_identity_snapshot
from tests.project.test_project_store import make_project


def flag_value(argv, flag):
    return argv[argv.index(flag) + 1]


def test_audit_session_disables_ui_suggestions_and_away_recap(tmp_path, monkeypatch):
    project = make_project()
    create_project(project, base=tmp_path)
    monkeypatch.setenv("CLAUDE_CODE_ENABLE_AWAY_SUMMARY", "1")
    launch = build_launch(project.slug, tmp_path)
    assert flag_value(launch.argv, "--prompt-suggestions") == "false"

    observed = {}

    def fake_exec(command, argv):
        observed["away"] = os.environ.get("CLAUDE_CODE_ENABLE_AWAY_SUMMARY")
        observed["suggestions"] = flag_value(argv, "--prompt-suggestions")

    # The same launcher path is used by existing and pending projects.
    monkeypatch.setattr("drystone.mcp.launcher.build_launch", lambda *a, **k: launch)
    from drystone.mcp.launcher import launch_audit

    launch_audit(project.slug, exec_fn=fake_exec)
    assert observed == {"away": "0", "suggestions": "false"}
    assert os.environ["CLAUDE_CODE_ENABLE_AWAY_SUMMARY"] == "1"


def test_pending_audit_disables_ui_suggestions(tmp_path):
    launch = build_launch("New Audit", tmp_path, new=True)
    assert flag_value(launch.argv, "--prompt-suggestions") == "false"


def test_build_launch_limits_tools_and_binds_project(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    plugin_dir = tmp_path / "audit plugin"
    launch = build_launch(project.slug, tmp_path, plugin_dir, claude="test-claude")

    assert launch.argv[0] == "test-claude"
    assert flag_value(launch.argv, "--permission-mode") == "default"
    assert flag_value(launch.argv, "--model") == "sonnet"
    assert flag_value(launch.argv, "--tools") == "WebSearch,WebFetch"
    assert "--strict-mcp-config" in launch.argv
    config_path = Path(flag_value(launch.argv, "--mcp-config"))
    assert config_path.parent == directory
    assert not config_path.exists()
    assert flag_value(launch.argv, "--allowedTools") == "mcp__drystone__*"
    assert flag_value(launch.argv, "--plugin-dir") == str(plugin_dir)
    assert launch.cwd == directory
    servers = launch.config["mcpServers"]
    assert set(servers) == {"drystone"}
    server = servers["drystone"]
    assert server["command"] == sys.executable
    assert server["args"] == [
        "-P",
        "-m",
        "drystone",
        "mcp",
        "--project",
        project.slug,
        "--projects-dir",
        str(tmp_path),
    ]
    assert server["env"]["PYTHONPATH"] == str(Path(drystone.__file__).resolve().parents[1])


@pytest.mark.parametrize("stale", [False, True], ids=["missing", "stale"])
def test_build_launch_prepares_current_band_state(tmp_path, stale):
    project = make_project(active_phase="phase-1")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    save_identity_snapshot(directory, project)
    state_file = directory / "mcp" / "ui_state.json"
    if stale:
        state_file.parent.mkdir(exist_ok=True)
        state_file.write_text('{"version": 1, "phase": null}', encoding="utf-8")

    build_launch(project.slug, tmp_path)

    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert state["project"]["name"] == project.name
    phase = state["phase"]
    assert (phase["id"], phase["status"]) == ("phase-1", "in_progress")
    assert phase["total"] - phase["resolved"] == 6
    assert next(item["state"] for item in phase["items"] if item["id"] == "1.1") == "addressed"


def test_build_launch_refuses_missing_project(tmp_path):
    with pytest.raises(ProjectError, match="Project 'missing' is unavailable"):
        build_launch("missing", tmp_path, tmp_path / "plugin")


def test_audit_cli_writes_config_and_execs_from_project(monkeypatch):
    project = make_project()
    directory = create_project(project)
    original_cwd = Path.cwd()
    observed = {}

    def fake_exec(command, argv):
        config_path = Path(flag_value(argv, "--mcp-config"))
        observed.update(
            command=command,
            cwd=Path.cwd(),
            config=json.loads(config_path.read_text(encoding="utf-8")),
            config_mode=config_path.stat().st_mode & 0o777,
            plugin=Path(flag_value(argv, "--plugin-dir")),
        )

    monkeypatch.setattr(os, "execvp", fake_exec)

    assert main(["audit", project.slug]) == 0
    assert Path.cwd() == original_cwd
    assert observed["command"] == "claude"
    assert observed["cwd"] == directory
    assert observed["config_mode"] == 0o600
    assert observed["config"] == build_launch(project.slug).config
    manifest = observed["plugin"] / ".claude-plugin" / "plugin.json"
    assert json.loads(manifest.read_text(encoding="utf-8"))["name"] == "drystone-audit"


def test_launch_passes_a_scoped_environment_to_plugin_stop_hook(monkeypatch):
    project = make_project()
    directory = create_project(project)
    monkeypatch.setenv("PYTHONPATH", "previous path")
    monkeypatch.setenv("DRYSTONE_PROJECT", "previous-project")
    monkeypatch.delenv("DRYSTONE_PYTHON", raising=False)
    monkeypatch.delenv("DRYSTONE_PROJECTS_DIR", raising=False)
    observed = {}

    def fake_exec(command, argv):
        observed.update(os.environ)
        plugin = Path(flag_value(argv, "--plugin-dir"))
        hook_file = plugin / "hooks" / "hooks.json"
        hook = json.loads(hook_file.read_text(encoding="utf-8"))
        assert hook == {
            "hooks": {
                "Stop": [
                    {
                        "hooks": [
                            {
                                "type": "command",
                                "command": '"$DRYSTONE_PYTHON" -P -m drystone hook stop',
                            }
                        ]
                    }
                ]
            }
        }

    monkeypatch.setattr(os, "execvp", fake_exec)
    assert main(["audit", project.slug]) == 0
    assert observed["DRYSTONE_PYTHON"] == sys.executable
    assert observed["DRYSTONE_PROJECT"] == project.slug
    assert observed["DRYSTONE_PROJECTS_DIR"] == str(directory.parent)
    assert observed["PYTHONPATH"] == str(Path(drystone.__file__).resolve().parents[1])
    assert os.environ["PYTHONPATH"] == "previous path"
    assert os.environ["DRYSTONE_PROJECT"] == "previous-project"
    assert "DRYSTONE_PYTHON" not in os.environ and "DRYSTONE_PROJECTS_DIR" not in os.environ


def test_audit_new_preserves_isolation_and_binds_pending_project(monkeypatch):
    name = "Northwind PCI Review"
    slug = "northwind-pci-review"
    root = Path(os.environ["XDG_DATA_HOME"]) / "drystone" / "projects"
    original_cwd = Path.cwd()
    observed = {}

    def fake_exec(command, argv):
        config_path = Path(flag_value(argv, "--mcp-config"))
        observed.update(
            command=command,
            argv=argv,
            cwd=Path.cwd(),
            config_path=config_path,
            config=json.loads(config_path.read_text(encoding="utf-8")),
            mode=config_path.stat().st_mode & 0o777,
            hook_python=os.environ["DRYSTONE_PYTHON"],
            hook_slug=os.environ["DRYSTONE_PROJECT"],
            hook_root=os.environ["DRYSTONE_PROJECTS_DIR"],
        )

    monkeypatch.setattr(os, "execvp", fake_exec)

    assert main(["audit", "--new", name]) == 0
    assert observed["command"] == "claude"
    argv = observed["argv"]
    assert flag_value(argv, "--permission-mode") == "default"
    assert flag_value(argv, "--tools") == "WebSearch,WebFetch"
    assert "--strict-mcp-config" in argv
    assert flag_value(argv, "--allowedTools") == "mcp__drystone__*"
    assert Path(flag_value(argv, "--plugin-dir")).name == "drystone-audit"
    assert observed["cwd"] == observed["config_path"].parent == root
    assert observed["mode"] == 0o600
    servers = observed["config"]["mcpServers"]
    assert set(servers) == {"drystone"}
    server = servers["drystone"]
    assert server["command"] == sys.executable
    args = server["args"]
    assert args[:4] == ["-P", "-m", "drystone", "mcp"]
    assert flag_value(args, "--project") == slug
    assert flag_value(args, "--projects-dir") == str(root)
    assert "--pending" in args
    assert f"--name={name}" in args
    assert observed["hook_python"] == sys.executable
    assert observed["hook_slug"] == slug
    assert observed["hook_root"] == str(root)
    assert not (root / slug).exists()
    assert not (root / "mcp" / "ui_state.json").exists()
    assert Path.cwd() == original_cwd


def test_new_launch_warns_that_presentation_requires_reopening(monkeypatch, capsys):
    monkeypatch.setattr(os, "execvp", lambda *_: None)
    assert main(["audit", "--new", "Synthetic Review"]) == 0
    notice = capsys.readouterr().err
    assert "reopen" in notice.lower()
    assert "reabrir" in notice.lower()
    assert "Drystone" in notice


def test_audit_new_refuses_existing_slug_without_starting_claude(monkeypatch, capsys):
    project = make_project(slug="northwind-pci-review")
    directory = create_project(project)
    launched = []
    monkeypatch.setattr(os, "execvp", lambda *args: launched.append(args))

    assert main(["audit", "--new", "Northwind PCI Review"]) == 1
    assert "already exists" in capsys.readouterr().err
    assert not launched
    assert list(directory.parent.iterdir()) == [directory]


def test_new_launches_use_separate_configs_for_different_projects(tmp_path):
    first = build_launch("First Audit", tmp_path, new=True)
    second = build_launch("Second Audit", tmp_path, new=True)

    assert flag_value(first.argv, "--mcp-config") != flag_value(second.argv, "--mcp-config")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("new", [False, True], ids=["existing", "pending"])
def test_build_launch_appends_plugin_conduct_prompt(tmp_path, new):
    if new:
        target = "New Audit"
    else:
        project = make_project()
        create_project(project, base=tmp_path)
        target = project.slug

    launch = build_launch(target, tmp_path, new=new)

    plugin = Path(flag_value(launch.argv, "--plugin-dir"))
    prompt = Path(flag_value(launch.argv, "--append-system-prompt-file"))
    assert prompt == plugin / "conduct.md"
    assert prompt.is_file()


@pytest.mark.parametrize("new", [False, True], ids=["existing", "pending"])
def test_build_launch_adds_the_presentation_plugin_after_the_audit_plugin(tmp_path, new):
    if new:
        target = "New Audit"
    else:
        project = make_project()
        create_project(project, base=tmp_path)
        target = project.slug
    audit_plugin = tmp_path / "custom audit plugin"

    launch = build_launch(target, tmp_path, plugin_dir=audit_plugin, new=new)

    plugins = [
        Path(launch.argv[i + 1]) for i, arg in enumerate(launch.argv) if arg == "--plugin-dir"
    ]
    repo = Path(drystone.__file__).resolve().parents[1]
    assert plugins == [audit_plugin, repo / "plugins" / "drystone-mod"]
