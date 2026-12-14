"""Launch Claude Code with project-scoped Drystone tools and opt-in web access."""

import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from drystone.core.files import atomic_write_text
from drystone.mcp.auto_items import try_address_identity
from drystone.mcp.ui_state import refresh_ui_state
from drystone.project.models import slugify
from drystone.project.store import ProjectError, load_project, project_dir, projects_dir

_PACKAGE_ROOT = Path(__file__).resolve().parents[2]
_PLUGIN_DIR = _PACKAGE_ROOT / "plugins" / "drystone-audit"
_CONFIG_FILENAME = ".drystone-mcp.json"


@dataclass(frozen=True)
class Launch:
    argv: list[str]
    cwd: Path
    config_path: Path
    config: dict


def _new_slug(name: str) -> str:
    try:
        return slugify(name)
    except ValueError as exc:
        raise ProjectError(str(exc)) from exc


def build_launch(
    slug: str,
    base: Path | None = None,
    plugin_dir: Path = _PLUGIN_DIR,
    claude: str = "claude",
    *,
    new: bool = False,
) -> Launch:
    """Prepare the opening band and plan the invocation (using a name if new)."""
    pending_args = []
    if new:
        name, slug = slug, _new_slug(slug)
        root = directory = projects_dir(base).absolute()
        if root.is_symlink():
            raise ProjectError("projects directory must not be a symlink")
        target = root / slug
        if target.exists() or target.is_symlink():
            raise ProjectError(f"Project {slug!r} already exists")
        config_path = root / f".drystone-mcp-{slug}.json"
        pending_args = ["--pending", f"--name={name}"]
    else:
        directory = project_dir(slug, base=base).absolute()
        root = directory.parent
        load_project(slug, base=root)
        try_address_identity(directory)
        # Claude Code can start the presentation mod before starting the MCP server.
        refresh_ui_state(directory)
        config_path = directory / _CONFIG_FILENAME
    return Launch(
        argv=[
            claude,
            # Override user defaults that would skip web permission prompts.
            "--permission-mode",
            "default",
            # Audit sessions default to Sonnet; /model can still switch during a session.
            "--model",
            "sonnet",
            "--prompt-suggestions",
            "false",
            "--tools",
            "WebSearch,WebFetch",
            "--strict-mcp-config",
            "--mcp-config",
            str(config_path),
            "--allowedTools",
            "mcp__drystone__*",
            "--plugin-dir",
            str(plugin_dir.absolute()),
            "--plugin-dir",
            str(_PACKAGE_ROOT / "plugins" / "drystone-mod"),
            "--append-system-prompt-file",
            str(plugin_dir.absolute() / "conduct.md"),
        ],
        cwd=directory,
        config_path=config_path,
        config={
            "mcpServers": {
                "drystone": {
                    "type": "stdio",
                    "command": sys.executable,
                    # Import the same Drystone code without searching the audit directory.
                    "args": [
                        "-P",
                        "-m",
                        "drystone",
                        "mcp",
                        "--project",
                        slug,
                        "--projects-dir",
                        str(root),
                        *pending_args,
                    ],
                    "env": {"PYTHONPATH": str(_PACKAGE_ROOT)},
                }
            }
        },
    )


def launch_audit(
    slug: str, *, new: bool = False, exec_fn: Callable[[str, list[str]], None] | None = None
) -> None:
    """Persist the private config and replace the launcher with Claude Code."""
    launch = build_launch(slug, new=new)
    if new:
        slug = _new_slug(slug)
        launch.cwd.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write_text(launch.config_path, json.dumps(launch.config, indent=2) + "\n", mode=0o600)
    hook_env = {
        "DRYSTONE_PYTHON": sys.executable,
        "DRYSTONE_PROJECT": slug,
        "DRYSTONE_PROJECTS_DIR": str(launch.cwd if new else launch.cwd.parent),
        "PYTHONPATH": str(_PACKAGE_ROOT),
        "CLAUDE_CODE_ENABLE_AWAY_SUMMARY": "0",
    }
    previous_env = {key: os.environ.get(key) for key in hook_env}
    previous_cwd = Path.cwd()
    os.chdir(launch.cwd)
    try:
        if new:
            print(
                "Drystone: the presentation mod may not appear while creating a new project; "
                "reopen the saved project to show its band and pane. / "
                "El mod de Drystone puede no aparecer al crear un proyecto; "
                "reabrir el proyecto guardado permite ver la banda y el panel.",
                file=sys.stderr,
                flush=True,
            )
        os.environ.update(hook_env)
        (exec_fn or os.execvp)(launch.argv[0], launch.argv)
    finally:
        # Only reached on failure or with an injected exec that returns.
        for key, value in previous_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        os.chdir(previous_cwd)
