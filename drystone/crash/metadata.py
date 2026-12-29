"""Metadata helpers for crash bundles."""

from __future__ import annotations

import json
import os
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


def project_identifiers() -> list[tuple[str, str]]:
    """Slugs, names and profiles of the saved projects: client names that must never leave.

    Best effort: a crash must never be hidden by a failure to read the project store.
    """
    from drystone.project.store import list_projects

    found: list[tuple[str, str]] = []
    try:
        for project in list_projects().projects:
            found.append(("PROJECT", project.slug))
            found.append(("PROJECT", project.name))
            if project.profile:
                found.append(("PROFILE", project.profile))
    except Exception:  # noqa: BLE001 - redaction support must not raise inside crash handling
        pass
    return found
