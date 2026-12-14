"""Local, path-safe evidence citation checks."""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, field_validator

from drystone.core.evidence import CollectionStatus, EvidenceEntry, SnapshotManifest
from drystone.core.patterns import AWS_REGION, EVIDENCE_KEY

ARTEFACT_DIRECTORIES = ("live", "inputs", "references")
MANIFEST_KEY = "snapshot/manifest"


class SnapshotCitation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    snapshot: str
    key: str
    region: str

    @field_validator("snapshot")
    @classmethod
    def safe_segment(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) or value in {".", ".."}:
            raise ValueError("snapshot must be a safe directory name")
        return value

    @field_validator("key")
    @classmethod
    def valid_key(cls, value: str) -> str:
        if not EVIDENCE_KEY.fullmatch(value):
            raise ValueError("invalid evidence key")
        return value

    @field_validator("region")
    @classmethod
    def valid_region(cls, value: str) -> str:
        if value != "global" and not AWS_REGION.fullmatch(value):
            raise ValueError("invalid region")
        return value


class ArtefactCitation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    path: str

    @field_validator("path")
    @classmethod
    def safe_path(cls, value: str) -> str:
        path = Path(value)
        parts = value.split("/")
        if (
            not value
            or path.is_absolute()
            or parts[0] not in ARTEFACT_DIRECTORIES
            or any(part in {".", ".."} for part in parts)
            or "\\" in value
            or "\x00" in value
        ):
            raise ValueError("artefact path must be inside a project evidence directory")
        return value


Citation = SnapshotCitation | ArtefactCitation


@dataclass(frozen=True)
class CitationCheck:
    exists: bool
    status: CollectionStatus | None = None
    reason: str | None = None


class _ReadLimitExceeded(OSError):
    pass


def _read_regular(
    root: Path,
    parts: tuple[str, ...],
    *,
    max_bytes: int | None = None,
    allow_truncate: bool = False,
) -> bytes:
    """Open a regular file through no-follow handles, optionally with a byte cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(root, flags | os.O_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            child = os.open(
                part, flags | (os.O_DIRECTORY if index < len(parts) - 1 else 0), dir_fd=fd
            )
            os.close(fd)
            fd = child
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("citation is not a regular file")
        if max_bytes is not None and metadata.st_size > max_bytes and not allow_truncate:
            raise _ReadLimitExceeded("file exceeds read limit")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read() if max_bytes is None else stream.read(max_bytes + 1)
        if max_bytes is None:
            return data
        if len(data) > max_bytes:
            if allow_truncate:
                return data[:max_bytes]
            raise _ReadLimitExceeded("file exceeds read limit")
        if metadata.st_size <= max_bytes and len(data) != metadata.st_size:
            raise OSError("citation changed while being read")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def read_snapshot_entry(project_dir: Path, citation: SnapshotCitation) -> EvidenceEntry | None:
    """Read a cited snapshot entry through the same no-symlink path checks as citations."""
    service, resource = citation.key.split("/")
    try:
        snapshot = _resolved_snapshot(project_dir, citation.snapshot)
    except (OSError, ValueError):
        return None
    parts = (
        "snapshots",
        snapshot,
        "evidence",
        service,
        resource,
        f"{citation.region}.json",
    )
    try:
        entry = EvidenceEntry.model_validate(json.loads(_read_regular(Path(project_dir), parts)))
    except (OSError, ValueError, UnicodeError):
        return None
    if (entry.key, entry.region) != (citation.key, citation.region):
        return None
    return entry


def _citation_parts(citation: Citation) -> tuple[str, ...] | str:
    if isinstance(citation, SnapshotCitation):
        if citation.key == MANIFEST_KEY:
            if citation.region != "global":
                return "manifest region must be global"
            return ("snapshots", citation.snapshot, "manifest.json")
        service, resource = citation.key.split("/")
        return (
            "snapshots",
            citation.snapshot,
            "evidence",
            service,
            resource,
            f"{citation.region}.json",
        )
    if isinstance(citation, ArtefactCitation):
        parts = tuple(citation.path.split("/"))
        if not parts or parts[0] not in ARTEFACT_DIRECTORIES:
            return "artefact path is outside evidence directories"
        return parts
    return "invalid citation"


def _resolved_parts(project_dir: Path, citation: Citation) -> tuple[str, ...] | str:
    if isinstance(citation, SnapshotCitation):
        snapshot = _resolved_snapshot(project_dir, citation.snapshot)
        return _citation_parts(citation.model_copy(update={"snapshot": snapshot}))
    if isinstance(citation, ArtefactCitation) and (
        "external-account-" in citation.path or "management-account" in citation.path
    ):
        from drystone.privacy.account_aliases import resolve_account_aliases

        path = resolve_account_aliases(citation.path, Path(project_dir))
        return _citation_parts(ArtefactCitation(path=path))
    return _citation_parts(citation)


def _resolved_snapshot(project_dir: Path, snapshot: str) -> str:
    if "external-account-" not in snapshot and "management-account" not in snapshot:
        return snapshot
    from drystone.privacy.account_aliases import resolve_account_aliases

    resolved = resolve_account_aliases(snapshot, Path(project_dir))
    SnapshotCitation(snapshot=resolved, key=MANIFEST_KEY, region="global")
    return resolved


def read_citation_text(project_dir: Path, citation: Citation) -> str:
    """Read citation text safely and mask credentials before display."""
    parts = _citation_parts(citation)
    if isinstance(parts, str):
        return f"Unavailable: {parts}"
    try:
        from drystone.ai.safety import mask_credentials

        parts = _resolved_parts(project_dir, citation)
        data = _read_regular(Path(project_dir), parts, max_bytes=65536)
        if isinstance(citation, SnapshotCitation) and citation.key == MANIFEST_KEY:
            SnapshotManifest.model_validate_json(data)
        text = data.decode("utf-8")
        return mask_credentials(text)[0]
    except (OSError, ValueError, UnicodeError) as exc:
        return f"Unavailable: {exc}"


def check_citation(project_dir: Path, citation: Citation) -> CitationCheck:
    """Check only the referenced file, without traversing symbolic links."""
    parts = _citation_parts(citation)
    if isinstance(parts, str):
        return CitationCheck(False, reason=parts)
    try:
        parts = _resolved_parts(project_dir, citation)
        data = _read_regular(Path(project_dir), parts)
        if isinstance(citation, SnapshotCitation) and citation.key == MANIFEST_KEY:
            SnapshotManifest.model_validate_json(data)
            return CitationCheck(True, CollectionStatus.collected)
        if isinstance(citation, SnapshotCitation):
            entry = EvidenceEntry.model_validate(json.loads(data))
            if (entry.key, entry.region) != (citation.key, citation.region):
                return CitationCheck(False, reason="evidence key or region mismatch")
            return CitationCheck(True, entry.status)
        return CitationCheck(True)
    except (OSError, ValueError, UnicodeError) as exc:
        return CitationCheck(False, reason=f"unavailable or invalid citation: {exc}")
