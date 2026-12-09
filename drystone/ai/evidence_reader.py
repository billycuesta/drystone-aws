"""Read only cited project evidence for a model, without changing sealed evidence.

This reader gates its own output. The caller must still isolate it as untrusted
prompt data and gate the complete outgoing prompt.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from drystone.ai.safety import credential_gate, mask_credentials
from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import (
    ArtefactCitation,
    SnapshotCitation,
    _read_regular,
    check_citation,
    read_snapshot_entry,
)
from drystone.project.snapshots import SnapshotView

READ_EVIDENCE_CHAR_LIMIT = 12_000


class EvidenceReadError(ValueError):
    """The requested evidence cannot be safely read or is not in the current view."""


@dataclass(frozen=True)
class EvidenceRequest:
    """Exactly one current-snapshot key/region pair or project artefact path."""

    key: str | None = None
    region: str | None = None
    path: str | None = None


def _user_data(value: Any) -> str:
    if not isinstance(value, str):
        return "<binary user data: unknown size>"
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return "<binary user data: invalid base64>"
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return f"<binary user data: {len(decoded)} bytes>"
    masked, _ = mask_credentials(text)
    return "<decoded from base64; credentials masked> " + masked


def _sanitize(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _user_data(item) if key == "UserData" else _sanitize(item)
            for key, item in value.items()
            if key != "ResponseMetadata"
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    return value


def _bound(text: str, max_chars: int) -> str:
    if max_chars < 64:
        raise ValueError("max_chars must be at least 64")
    if len(text) <= max_chars:
        return text
    note = f"\n<truncated; total {len(text)} characters>"
    return text[: max_chars - len(note)] + note


def read_evidence(
    project_directory: Path | str,
    snapshot_view: SnapshotView,
    request: EvidenceRequest,
    *,
    max_chars: int = READ_EVIDENCE_CHAR_LIMIT,
) -> str:
    """Return bounded, masked text for one current entry or citable artefact.

    Citation validation and descriptor-relative no-follow reads are delegated to
    the logbook's citation implementation; no path is ever opened directly here.
    """
    project = Path(project_directory)
    if request.path is not None and request.key is None and request.region is None:
        try:
            citation = ArtefactCitation(path=request.path)
        except ValidationError as exc:
            raise EvidenceReadError("invalid artefact path") from exc
        if not check_citation(project, citation).exists:
            raise EvidenceReadError("unavailable artefact path")
        try:
            raw = _read_regular(project, tuple(citation.path.split("/")))
        except OSError as exc:
            raise EvidenceReadError("unavailable artefact path") from exc
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            content = f"<binary artefact: {len(raw)} bytes>"
        else:
            try:
                parsed = json.loads(content)
            except (ValueError, RecursionError):
                pass
            else:
                content = json.dumps(_sanitize(parsed), separators=(",", ":"), ensure_ascii=False)
        text = f"artefact {citation.path}\n{content}"
    elif request.path is None and request.key is not None and request.region is not None:
        pair = (request.key, request.region)
        if pair not in snapshot_view:
            raise EvidenceReadError("unknown evidence key or region")
        expected, snapshot_name = snapshot_view[pair]
        try:
            citation = SnapshotCitation(
                snapshot=snapshot_name, key=request.key, region=request.region
            )
        except ValidationError as exc:
            raise EvidenceReadError("invalid evidence citation") from exc
        record = read_snapshot_entry(project, citation)
        if record is None or record != expected:
            raise EvidenceReadError("unavailable or changed snapshot evidence")
        result: dict[str, Any] = {
            "key": record.key,
            "region": record.region,
            "status": record.status.value,
        }
        if record.status is CollectionStatus.collected:
            result["data"] = _sanitize(record.data)
        else:
            result["error_code"] = record.error_code
            result["error_message"] = record.error_message
        text = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
    else:
        raise EvidenceReadError("request must specify a key and region or an artefact path")
    masked, _ = mask_credentials(text)
    result = _bound(masked, max_chars)
    credential_gate(result)
    return result
