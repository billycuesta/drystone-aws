"""Silent CLI entry points used by the audit plugin and its background worker."""

import os
import subprocess
import sys
from functools import cached_property
from pathlib import Path
from typing import TextIO

from drystone.ai.backends import AIBackend, get_backend
from drystone.ai.config import AIConfig, load_config
from drystone.project.store import ProjectError, load_project, project_dir

from .archive import record_error, stop


class _ConfiguredExtractor:
    @cached_property
    def backend(self) -> AIBackend:
        saved = load_config()
        # Audit mode uses the Claude Code subscription, not a separately configured API.
        return get_backend(saved if saved and saved.backend == "claude-code" else AIConfig())

    def complete(self, prompt: str, *, system: str, timeout: float) -> str:
        return self.backend.complete(prompt, system=system, timeout=timeout)


def _detach(project: Path) -> None:
    subprocess.Popen(
        [sys.executable, "-P", "-m", "drystone", "hook", "extract"],
        cwd=project,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def run_hook(command: str, stdin: TextIO) -> int:
    slug = os.environ.get("DRYSTONE_PROJECT", "")
    base = Path(os.environ.get("DRYSTONE_PROJECTS_DIR", ""))
    if not slug or not base.is_absolute():
        return 0
    try:
        project = project_dir(slug, base=base)
    except (ProjectError, OSError, RuntimeError):
        return 0  # No trusted project directory in which to report the error.
    try:
        load_project(slug, base=base)
        if command == "stop":
            return stop(project, stdin, runner=_detach)
        from .extract import extract_pending

        extract_pending(project, _ConfiguredExtractor())
    except Exception:  # Hook failures must never print or interrupt the interactive session.
        record_error(project, command, "could not run the scribe hook")
    return 0
