"""Private, collision-safe storage of rendered on-demand reports."""

import os
import re
import subprocess
import sys
from pathlib import Path

from drystone.project.store import ProjectError, project_dir

from .blocks import ReportError

REPORTS_FOLDER = "reports"
REPORT_OPEN_DISABLED_ENV = "DRYSTONE_NO_REPORT_OPEN"
_STEM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
_MAX_ATTEMPTS = 1000


def store_report(slug: str, document: str, *, stem: str, base: Path | None = None) -> Path:
    """Write a report into the project reports folder; an existing file is never replaced."""
    if not _STEM.fullmatch(stem):
        raise ReportError("invalid report file name")
    try:
        reports = project_dir(slug, base=base) / REPORTS_FOLDER
    except ProjectError as exc:
        raise ReportError(str(exc)) from exc
    if reports.is_symlink():
        raise ReportError("reports folder must not be a symlink")
    try:
        reports.mkdir(mode=0o700, exist_ok=True)
    except OSError as exc:
        raise ReportError(f"reports folder is unavailable: {exc}") from exc
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for ordinal in range(1, _MAX_ATTEMPTS + 1):
        name = f"{stem}.html" if ordinal == 1 else f"{stem}-{ordinal}.html"
        path = reports / name
        if os.path.lexists(path.with_suffix(".json")):  # the sidecar name is taken as well
            continue
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            continue
        except OSError as exc:
            raise ReportError(f"report could not be created: {exc}") from exc
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(document)
        return path
    raise ReportError("too many reports with this name")


def launch(path: Path) -> bool:
    """Ask the platform to open a file or folder in its default app; False when it cannot.

    The path is passed as one argument, never through a shell. Nothing is printed, and a
    missing or failing opener (OSError) returns False instead of failing the caller.
    """
    command = ["open", str(path)] if sys.platform == "darwin" else ["xdg-open", str(path)]
    try:
        subprocess.Popen(  # noqa: S603 - fixed program, path as a single argument
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return False
    return True


def open_new_report(path: Path) -> None:
    """Open a report that was just created, unless the auditor disabled it."""
    if os.environ.get(REPORT_OPEN_DISABLED_ENV):
        return
    launch(path)
