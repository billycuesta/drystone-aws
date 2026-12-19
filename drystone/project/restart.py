"""Audit restart: keep a project's evidence and context, archive all of its audit work."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from drystone.core.files import atomic_write_text
from drystone.logbook.models import EntryType
from drystone.logbook.store import append, read_logbook
from drystone.project.models import ProjectModel
from drystone.project.store import load_project, save_project
from drystone.report import store as report_store

ARCHIVE_FOLDER = "archive"
LOGBOOK_FILE = "logbook.jsonl"
PROJECT_FILE = "project.json"
# Everything else in the project folder is audit work and moves into the archive.
KEPT_NAMES = frozenset(
    {
        PROJECT_FILE,
        "context.json",
        "snapshots",
        "account-aliases.json",
        ".account-aliases.lock",
        ".account-alias-manager",
        ".credential-marker-key",
        ".drystone-mcp.json",
        ".session.lock",
    }
)


class RestartError(ValueError):
    """The audit restart was refused or could not be completed safely."""


class RestartRollbackError(RestartError):
    """The restart failed and its undo failed too; the previous work is in `archive`."""

    def __init__(self, archive: Path) -> None:
        super().__init__("audit restart could not be rolled back")
        self.archive = archive


@dataclass(frozen=True)
class RestartPlan:
    archived_entries: int
    reports: int
    kept_lines: tuple[bytes, ...]
    kept_scope_decisions: int


def archive_name(now: datetime) -> str:
    return f"restart-{now:%Y%m%dT%H%M%S%f}Z"


def _real_directory(directory: Path) -> None:
    if directory.is_symlink() or not directory.is_dir():
        raise RestartError("project must be an existing real directory")


def plan(directory: Path) -> RestartPlan:
    """Read what a restart would keep and archive, refusing unreadable or damaged logbooks."""
    _real_directory(directory)
    view = read_logbook(directory)
    if view.problems:
        raise RestartError("logbook has unreadable lines")
    path = directory / LOGBOOK_FILE
    lines = [line for line in path.read_bytes().split(b"\n") if line] if path.exists() else []
    if len(lines) != len(view.entries):
        raise RestartError("logbook lines do not match its entries")
    kept: list[bytes] = []
    kept_scope_decisions = 0
    for line, entry in zip(lines, view.entries, strict=True):
        if entry.type == EntryType.scope_decision:
            kept_scope_decisions += 1
            kept.append(line)
        elif entry.type == EntryType.snapshot_collected:
            kept.append(line)
    reports_folder = directory / report_store.REPORTS_FOLDER
    if reports_folder.is_symlink():
        raise RestartError("reports folder must not be a symlink")
    reports = 0
    if reports_folder.is_dir():
        reports = sum(
            1 for item in reports_folder.glob("*.html") if item.is_file() and not item.is_symlink()
        )
    return RestartPlan(len(view.entries) - len(kept), reports, tuple(kept), kept_scope_decisions)


def perform(directory: Path, *, slug: str, base: Path, name: str) -> Path:
    """Archive the audit work into `archive/<name>` and clear the active phase and item.

    The caller holds the exclusive session lock. On failure everything is moved back.
    Returns the archive folder.
    """
    restart_plan = plan(directory)
    archive = directory / ARCHIVE_FOLDER
    archive_created = False
    if archive.is_symlink() or (archive.exists() and not archive.is_dir()):
        raise RestartError("archive folder is not a real directory")
    if not archive.exists():
        archive.mkdir(mode=0o700)
        archive_created = True
    target = archive / name
    if target.exists() or target.is_symlink():
        raise RestartError("archive folder already exists")
    target.mkdir(mode=0o700)

    moved: list[str] = []
    writing_logbook = False
    try:
        for child in sorted(directory.iterdir()):
            if child.name in KEPT_NAMES or child.name == ARCHIVE_FOLDER:
                continue
            child.rename(target / child.name)
            moved.append(child.name)
        writing_logbook = True
        if restart_plan.kept_lines:
            text = b"\n".join(restart_plan.kept_lines).decode("utf-8") + "\n"
            atomic_write_text(directory / LOGBOOK_FILE, text, mode=0o600)
        append(directory, {"type": "audit_restarted", "archive": name})
        project = load_project(slug, base=base)
        cleared = ProjectModel.model_validate(
            project.model_dump() | {"active_phase": None, "active_item": None}
        )
        save_project(slug, cleared, base=base)
    except Exception as exc:
        # project.json is only replaced by save_project, which is atomic: if it failed, the
        # original file is still in place and needs no restoring.
        _rollback(
            directory,
            target,
            moved,
            archive if archive_created else None,
            writing_logbook=writing_logbook,
        )
        if isinstance(exc, RestartError):
            raise
        raise RestartError(f"audit restart failed: {exc}") from exc
    return target


def _rollback(
    directory: Path,
    target: Path,
    moved: list[str],
    created_archive: Path | None,
    *,
    writing_logbook: bool,
) -> None:
    try:
        # If a move failed, the live logbook may still be the original.
        if writing_logbook:
            (directory / LOGBOOK_FILE).unlink(missing_ok=True)
        for name in reversed(moved):
            (target / name).rename(directory / name)
        target.rmdir()
        if created_archive is not None:
            created_archive.rmdir()
    except OSError as exc:
        raise RestartRollbackError(target) from exc
