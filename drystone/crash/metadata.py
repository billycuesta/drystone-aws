"""Metadata helpers for crash bundles."""

from __future__ import annotations

import json
import os
import stat
from importlib import metadata
from pathlib import Path


def git_commit() -> str | None:
    """Return Drystone install VCS commit, never the user's current repository commit."""

    try:
        direct_url = metadata.distribution("drystone").read_text("direct_url.json")
    except metadata.PackageNotFoundError:
        return None
    if not direct_url:
        return None
    try:
        payload = json.loads(direct_url)
    except json.JSONDecodeError:
        return None
    commit = payload.get("vcs_info", {}).get("commit_id")
    return commit[:12] if isinstance(commit, str) and commit else None


def _is_profile_flag(flag: str) -> bool:
    return len(flag) >= len("--p") and "--profile".startswith(flag)


def profiles_from(args: list[str]) -> list[str]:
    profiles: list[str] = []
    for index, arg in enumerate(args):
        flag, separator, value = arg.partition("=")
        if not _is_profile_flag(flag):
            continue
        if separator:
            profiles.append(value)
        elif index + 1 < len(args):
            profiles.append(args[index + 1])
    if os.environ.get("AWS_PROFILE"):
        profiles.append(os.environ["AWS_PROFILE"])
    return profiles


def snapshots_from(args: list[str]) -> list[Path]:
    """Path-like CLI arguments whose names must not leave the machine.

    The subcommand itself, flags and the bare ``.``/``..`` are never snapshots: replacing them
    would rewrite every ``audit`` word or every dot in the report.
    """
    snapshots: list[Path] = []
    for index, arg in enumerate(args):
        if index == 0 or arg.startswith("-") or arg in {".", ".."}:
            continue
        path = Path(arg)
        if "/" in arg or "\\" in arg or arg.endswith(".json") or path.is_dir():
            snapshots.append(path)
    return snapshots


def _recover_project_identifiers(slug: str) -> list[tuple[str, str]]:
    """Read text identifiers without requiring the rest of the project to validate."""
    from drystone.project.store import project_dir

    try:
        path = project_dir(slug) / "project.json"
        if not stat.S_ISREG(path.lstat().st_mode):
            return []
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return []
    if not isinstance(payload, dict):
        return []

    found = []
    for key, kind in (("name", "PROJECT"), ("profile", "PROFILE")):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            found.append((kind, value))
    return found


def project_identifiers() -> tuple[list[tuple[str, str]], bool]:
    """Return identifiers and whether project redaction has enough information to proceed."""
    from drystone.project.store import list_projects, projects_dir

    try:
        listed = list_projects()
        if not (listed.projects or listed.invalid):
            # Some Python versions report an inaccessible path as missing in Path.exists().
            try:
                projects_dir().stat()
            except FileNotFoundError:
                pass  # An absent projects root is normal on a fresh install.
    except Exception:  # noqa: BLE001 - keep the local bundle even when enumeration fails
        try:
            # Mask all entry names without reading any project files or following child links.
            names = sorted(entry.name for entry in projects_dir().iterdir())
        except Exception:  # noqa: BLE001 - no reliable source of names; sharing must stop
            return [], False
        return [("PROJECT", name) for name in names], False

    found = []
    complete = True
    for slug in listed.invalid:
        found.append(("PROJECT", slug))
        recovered = _recover_project_identifiers(slug)
        found.extend(recovered)
        if len(recovered) != 2:
            complete = False
    for project in listed.projects:
        found.append(("PROJECT", project.slug))
        found.append(("PROJECT", project.name))
        if project.profile:
            found.append(("PROFILE", project.profile))
    return found, complete
