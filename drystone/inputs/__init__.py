"""Store auditor-provided evidence as private, cited project artefacts.

``add_text_input`` and ``add_screenshot`` return an ``AuditorInputRecord`` with
``kind``, ``phase_id``, ``item_id``, project-relative ``path``, ``citation`` and
``entry`` (the appended ``AuditorInput`` logbook record). File bytes are never
redacted; only the logbook description is masked.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from drystone.ai.safety import mask_credentials
from drystone.logbook.citations import ArtefactCitation
from drystone.logbook.models import AuditorInput
from drystone.logbook.store import append

SCREENSHOT_SIZE_CAP = 5 * 1024 * 1024
_SLUG_CHARS = re.compile(r"[^a-z0-9]+")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class AuditorInputRecord:
    kind: Literal["text", "image"]
    phase_id: str
    item_id: str
    path: str  # project-relative, inside inputs/
    citation: ArtefactCitation
    entry: AuditorInput


def _slug(value: str) -> str:
    safe, _ = mask_credentials(value)
    return _SLUG_CHARS.sub("-", safe.lower()).strip("-")[:48].strip("-") or "input"


def _image_extension(data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    raise ValueError("screenshot must contain PNG, JPEG, GIF or WebP magic bytes")


def _read_image(source_path: Path) -> bytes:
    try:
        fd = os.open(source_path, os.O_RDONLY | _NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError("screenshot source must be a regular non-symlink file") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("screenshot source must be a regular non-symlink file")
        if metadata.st_size > SCREENSHOT_SIZE_CAP:
            raise ValueError("screenshot exceeds SCREENSHOT_SIZE_CAP")
        # One bounded read from the held fd; no second open, stat-by-path or image decoder.
        data = os.read(fd, SCREENSHOT_SIZE_CAP + 1)
        if len(data) > SCREENSHOT_SIZE_CAP:
            raise ValueError("screenshot exceeds SCREENSHOT_SIZE_CAP")
        return data
    finally:
        os.close(fd)


def _inputs_fd(project_dir: Path) -> int:
    """Hold the destination directory open without traversing a project/inputs link."""
    try:
        project_fd = os.open(project_dir, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)
        try:
            try:
                os.mkdir("inputs", 0o700, dir_fd=project_fd)
            except FileExistsError:
                pass
            fd = os.open("inputs", os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW, dir_fd=project_fd)
        finally:
            os.close(project_fd)
        os.fchmod(fd, 0o700)
        return fd
    except OSError as exc:
        raise ValueError("inputs must be a real directory in an existing project") from exc


def _save(
    project_dir: Path,
    phase_id: str,
    item_id: str,
    topic: str,
    data: bytes,
    extension: str,
    description: str,
    kind: Literal["text", "image"],
) -> AuditorInputRecord:
    project_dir = Path(project_dir)
    # Never allow caller-provided text to become a path component without slugging.
    name = (
        f"{_slug(phase_id)}-{_slug(topic)}-{datetime.now(UTC):%Y%m%d}-{uuid4().hex[:12]}{extension}"
    )
    citation = ArtefactCitation(path=f"inputs/{name}")
    directory_fd = _inputs_fd(project_dir)
    temp = f".{name}.{uuid4().hex}.tmp"
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                fd = -1
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        os.replace(temp, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        # A failed write leaves no partial artefact; a committed file is never removed.
        try:
            os.unlink(temp, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        os.close(directory_fd)
    masked, _ = mask_credentials(description)
    entry = append(
        project_dir,
        {
            "type": "auditor_input",
            "text": masked,
            "citations": (citation,),
            "phase_id": phase_id,
            "item_id": item_id,
            "kind": kind,
        },
    )
    assert isinstance(entry, AuditorInput)
    return AuditorInputRecord(kind, phase_id, item_id, citation.path, citation, entry)


def add_text_input(
    project_dir: Path, phase_id: str, item_id: str, text: str, *, label: str | None = None
) -> AuditorInputRecord:
    """Persist raw UTF-8 pasted text and append a credential-masked citation."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    topic = label if label is not None else item_id
    return _save(
        project_dir,
        phase_id,
        item_id,
        topic,
        text.encode("utf-8"),
        ".txt",
        f"Auditor text for phase {phase_id}, item {item_id}: {text}",
        "text",
    )


def add_screenshot(
    project_dir: Path, phase_id: str, item_id: str, source_path: Path, *, topic: str
) -> AuditorInputRecord:
    """Copy one bounded image from a regular, non-symlink source and cite it."""
    data = _read_image(Path(source_path))
    extension = _image_extension(data)
    return _save(
        project_dir,
        phase_id,
        item_id,
        topic,
        data,
        extension,
        f"Auditor screenshot for phase {phase_id}, item {item_id}: {topic}",
        "image",
    )
