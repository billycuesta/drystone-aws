"""Private phase analysis documents and immutable, time-ordered snapshots."""

import json
import os
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock

from drystone.core.files import atomic_write_text

_PHASE_ID = re.compile(r"phase-[1-9]\Z")
_VERSION_ID = re.compile(r"[0-9]{8}T[0-9]{12}Z-[0-9a-f]{8}\Z")
_POINT_HEADING = re.compile(r"([1-9][0-9]*\.[1-9][0-9]*)(?:\s|$)")
_SECTION_WRITE_LOCK = Lock()


@dataclass(frozen=True)
class AnalysisSection:
    item_id: str | None
    title: str
    stale: bool
    stale_reasons: tuple[str, ...]


@dataclass(frozen=True)
class AnalysisVersion:
    version_id: str
    written_at: str
    item_id: str | None


@dataclass(frozen=True)
class AnalysisDocument:
    phase_id: str
    markdown: str
    sections: tuple[AnalysisSection, ...]
    versions: tuple[AnalysisVersion, ...]


def _phase(phase_id: str) -> None:
    if not isinstance(phase_id, str) or _PHASE_ID.fullmatch(phase_id) is None:
        raise ValueError("invalid phase id")


def _version(version_id: str) -> None:
    if not isinstance(version_id, str) or _VERSION_ID.fullmatch(version_id) is None:
        raise ValueError("invalid version id")
    try:
        datetime.strptime(version_id[:21], "%Y%m%dT%H%M%S%f")
    except ValueError as exc:
        raise ValueError("invalid version date") from exc


def _private_dir(path: Path, *, create: bool = False) -> Path:
    if path.is_symlink():
        raise ValueError("analysis directory must not be a symlink")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    return path


def _paths(project_dir: Path, phase_id: str, *, create: bool = False) -> tuple[Path, Path, Path]:
    _phase(phase_id)
    root = _private_dir(Path(project_dir) / "analysis", create=create)
    history = _private_dir(root / "history", create=create)
    phase_history = _private_dir(history / phase_id, create=create)
    return root / f"{phase_id}.md", phase_history, phase_history / "versions.json"


def _read_text(path: Path) -> str:
    if path.is_symlink():
        raise ValueError("analysis file must not be a symlink")
    return path.read_text(encoding="utf-8")


def _next_version(versions: tuple[AnalysisVersion, ...], item_id: str | None) -> AnalysisVersion:
    now = datetime.now(UTC)
    if versions:
        last = datetime.strptime(versions[-1].version_id[:21], "%Y%m%dT%H%M%S%f").replace(
            tzinfo=UTC
        )
        if now <= last:
            now = last + timedelta(microseconds=1)
    return AnalysisVersion(
        f"{now:%Y%m%dT%H%M%S%f}Z-{secrets.token_hex(4)}", now.isoformat(), item_id
    )


def _versions(path: Path) -> tuple[AnalysisVersion, ...]:
    try:
        records = json.loads(_read_text(path))
    except FileNotFoundError:
        return ()
    if not isinstance(records, list):
        raise ValueError("invalid analysis versions")
    versions = []
    for row in records:
        if not isinstance(row, dict) or set(row) != {"version_id", "written_at", "item_id"}:
            raise ValueError("invalid analysis version metadata")
        version = AnalysisVersion(**row)
        _version(version.version_id)
        if not isinstance(version.written_at, str) or not isinstance(
            version.item_id, (str, type(None))
        ):
            raise ValueError("invalid analysis version metadata")
        timestamp = datetime.fromisoformat(version.written_at)
        if timestamp.tzinfo is None or timestamp.utcoffset() != timedelta(0):
            raise ValueError("analysis versions must use UTC")
        if versions and version.version_id <= versions[-1].version_id:
            raise ValueError("analysis versions must be chronological")
        versions.append(version)
    return tuple(versions)


def _sections(markdown: str) -> tuple[AnalysisSection, ...]:
    sections = []
    fence_char = None
    fence_len = 0
    for line in markdown.splitlines():
        fence = re.match(r"^\s{0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            marker = fence.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif (
                marker[0] == fence_char and len(marker) >= fence_len and not fence.group(2).strip()
            ):
                fence_char = None
            continue
        if fence_char is not None or not line.startswith("## "):
            continue
        title = line[3:].strip()
        match = _POINT_HEADING.match(title)
        if match or title == "Findings":
            sections.append(AnalysisSection(match.group(1) if match else None, title, False, ()))
    return tuple(sections)


def read_analysis(project_dir: Path, phase_id: str) -> AnalysisDocument | None:
    """Read the current document and its oldest-first version metadata, if present."""
    current, _, index = _paths(project_dir, phase_id)
    try:
        markdown = _read_text(current)
    except FileNotFoundError:
        return None
    sections = _sections(markdown)
    from drystone.logbook.store import claim_status, read_logbook

    view = read_logbook(project_dir)
    sources = {}
    phase_updates = [
        current_entry.entry
        for current_entry in view.by_type("analysis_updated")
        if current_entry.entry.phase_id == phase_id
    ]
    for entry in phase_updates:
        if entry.item_id is not None:
            sources[entry.item_id] = entry.source_entry_ids
    if phase_updates and phase_updates[-1].findings_source_entry_ids is not None:
        sources[None] = phase_updates[-1].findings_source_entry_ids
    elif any(section.item_id is None for section in sections):
        sources[None] = tuple(
            current_entry.entry.id
            for current_entry in view.by_type("finding")
            if current_entry.entry.phase_id == phase_id
        )
    annotated = []
    for section in sections:
        reasons = tuple(
            dict.fromkeys(
                reason
                for entry_id in sources.get(section.item_id, ())
                for status in (claim_status(view, entry_id),)
                if not status.valid or status.needs_correction
                for reason in status.reasons
            )
        )
        annotated.append(AnalysisSection(section.item_id, section.title, bool(reasons), reasons))
    return AnalysisDocument(phase_id, markdown, tuple(annotated), _versions(index))


def read_analysis_version(project_dir: Path, phase_id: str, version_id: str) -> str:
    """Read a listed version only; reject malformed identifiers before accessing paths."""
    _version(version_id)
    current, history, index = _paths(project_dir, phase_id)
    versions = _versions(index)
    if not versions or version_id not in {v.version_id for v in versions}:
        raise FileNotFoundError(f"unknown analysis version: {version_id}")
    path = current if version_id == versions[-1].version_id else history / f"{version_id}.md"
    return _read_text(path)


def write_section(project_dir: Path, phase_id: str, item_id: str, *, draft_text: str | None = None):
    """Assemble and persist a confirmed point under the in-process writer lock."""
    from .writer import write_section as assemble

    with _SECTION_WRITE_LOCK:
        return assemble(project_dir, phase_id, item_id, draft_text=draft_text)


def write_analysis_document(
    project_dir: Path, phase_id: str, markdown: str, *, item_id: str | None
) -> AnalysisVersion:
    """Persist a complete document; retain the prior version before replacing it.

    This is a storage primitive, not the acceptance writer: callers build the
    accepted content and arrange logbook updates separately.
    """
    if not isinstance(markdown, str) or not isinstance(item_id, (str, type(None))):
        raise ValueError("invalid analysis content or item")
    current, history, index = _paths(project_dir, phase_id, create=True)
    versions = _versions(index)
    if current.exists() or current.is_symlink():
        if not versions:
            raise ValueError("existing analysis document has no version metadata")
        previous = _read_text(current)
        old_path = history / f"{versions[-1].version_id}.md"
        if old_path.exists() or old_path.is_symlink():
            archived = _read_text(old_path)
            if archived != previous:
                # The current file was replaced, but its index update failed. Record
                # that complete document before continuing so the next write can proceed.
                recovered = _next_version(versions, None)
                versions = (*versions, recovered)
                atomic_write_text(
                    index,
                    json.dumps([vars(version) for version in versions], indent=2) + "\n",
                    mode=0o600,
                )
                old_path = history / f"{recovered.version_id}.md"
            else:
                old_path = None
        if old_path is not None and not old_path.exists() and not old_path.is_symlink():
            atomic_write_text(old_path, previous, mode=0o600)
        elif old_path is not None:
            raise ValueError("analysis history version already exists")
    elif versions:
        raise ValueError("analysis document missing for version metadata")
    version = _next_version(versions, item_id)
    atomic_write_text(current, markdown, mode=0o600)
    atomic_write_text(
        index,
        json.dumps([vars(v) for v in (*versions, version)], indent=2) + "\n",
        mode=0o600,
    )
    return version
