"""Resolve the audit caller from saved, cited evidence only."""

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from drystone.core.evidence import CollectionStatus, SnapshotManifest
from drystone.logbook.citations import (
    MANIFEST_KEY,
    ArtefactCitation,
    Citation,
    SnapshotCitation,
    _read_regular,
    read_snapshot_entry,
)
from drystone.logbook.models import ItemReviewed, LiveRead, SnapshotCollected
from drystone.logbook.store import LogbookView, _apply, read_logbook
from drystone.mcp.scribe.privacy import live_citation_token, safe_snapshot_citation
from drystone.project.models import ProjectModel

NO_RECORDED_IDENTITY = "No audit identity recorded."


class AuditIdentityCitation(str):
    """An inline snapshot reference emitted by the audit-identity builder."""


@dataclass(frozen=True)
class AuditIdentity:
    arn: str
    source: str
    citation: Citation
    token: str

    @property
    def verification(self) -> str:
        if isinstance(self.citation, SnapshotCitation):
            return "Verified through STS before snapshot collection"
        return "Verified through a saved STS GetCallerIdentity response"

    def fact_context(self) -> dict[str, str]:
        token = (
            AuditIdentityCitation(self.token)
            if isinstance(self.citation, SnapshotCitation)
            else self.token
        )
        return {"arn": self.arn, "source": self.source, "citation": token}


def _caller_in_project(arn: object, project: ProjectModel) -> bool:
    if not isinstance(arn, str):
        return False
    partition, account = re.escape(project.partition), re.escape(project.account_id)
    pattern = (
        rf"arn:{partition}:(?:iam::{account}:(?:root|(?:user|role)/[^\s]+)"
        rf"|sts::{account}:(?:assumed-role/[^/\s]+/[^/\s]+|federated-user/[^/\s]+))"
    )
    return re.fullmatch(pattern, arn) is not None


def _identity_from_point(
    directory: Path, project: ProjectModel, entry: ItemReviewed
) -> AuditIdentity | None:
    # The automatic 1.1 treatment cites the snapshot whose manifest recorded the STS caller.
    words = set((entry.conclusion or "").split())
    for citation in entry.citations:
        if not (
            isinstance(citation, SnapshotCitation)
            and citation.key == MANIFEST_KEY
            and citation.region == "global"
        ):
            continue
        try:
            raw = _read_regular(
                directory, ("snapshots", citation.snapshot, "manifest.json"), max_bytes=65536
            )
            manifest = SnapshotManifest.model_validate_json(raw)
            recorded = read_snapshot_entry(
                directory,
                SnapshotCitation(
                    snapshot=citation.snapshot, key="iam/account_summary", region="global"
                ),
            )
        except (OSError, ValueError, RecursionError):
            continue
        arn = manifest.collected_by
        if (
            not _caller_in_project(arn, project)
            or (arn not in words and f"{arn}." not in words)
            or manifest.account_id != project.account_id
            or manifest.partition != project.partition
            or recorded is None
            or recorded.status is not CollectionStatus.collected
        ):
            continue
        if token := safe_snapshot_citation(citation.snapshot, citation.key, citation.region):
            return AuditIdentity(arn, "point 1.1", citation, token)
    return None


def _identity_from_saved_run(
    directory: Path, project: ProjectModel, entry: LiveRead
) -> AuditIdentity | None:
    if entry.outcome != "success" or entry.exit_code != 0 or not entry.command:
        return None
    try:
        if shlex.split(entry.command)[:3] != ["aws", "sts", "get-caller-identity"]:
            return None
    except ValueError:
        return None
    for citation in entry.citations:
        if not isinstance(citation, ArtefactCitation) or not (
            token := live_citation_token(citation.path)
        ):
            continue
        try:
            raw = _read_regular(directory, tuple(citation.path.split("/")), max_bytes=65536)
            result = json.loads(raw)
            if not (
                isinstance(result, dict)
                and result.get("command") == entry.command
                and result.get("outcome") == "success"
                and type(result.get("exit_code")) is int
                and result["exit_code"] == 0
                and result.get("account_id") == project.account_id
                and result.get("truncated") is False
                and isinstance(result.get("stdout"), str)
            ):
                continue
            output = json.loads(result["stdout"])
        except (OSError, ValueError, RecursionError):
            continue
        if (
            isinstance(output, dict)
            and output.get("Account") == project.account_id
            and _caller_in_project(output.get("Arn"), project)
        ):
            return AuditIdentity(output["Arn"], "recorded STS identity read", citation, token)
    return None


@dataclass(frozen=True)
class CollectingIdentity:
    arn: str
    account_id: str
    token: str


def collecting_identity(
    directory: Path, project: ProjectModel, *, logbook: LogbookView | None = None
) -> CollectingIdentity | None:
    """Read the caller that collected the latest full snapshot, from its sealed manifest.

    Unlike resolve_audit_identity, this does not require a logbook treatment of 1.1.
    """
    view = read_logbook(directory) if logbook is None else logbook
    latest = next(
        (
            row.entry
            for row in reversed(view.current)
            if not row.retracted
            and isinstance(row.entry, SnapshotCollected)
            and row.entry.kind == "full"
        ),
        None,
    )
    if latest is None:
        return None
    try:
        raw = _read_regular(
            directory, ("snapshots", latest.snapshot, "manifest.json"), max_bytes=65536
        )
        manifest = SnapshotManifest.model_validate_json(raw)
    except (OSError, ValueError, RecursionError):
        return None
    arn = manifest.collected_by
    if (
        not _caller_in_project(arn, project)
        or manifest.account_id != project.account_id
        or manifest.partition != project.partition
    ):
        return None
    token = safe_snapshot_citation(latest.snapshot, MANIFEST_KEY, "global")
    if not token:
        return None
    return CollectingIdentity(arn, manifest.account_id, token)


def resolve_audit_identity(
    directory: Path,
    project: ProjectModel,
    *,
    logbook: LogbookView | None = None,
    before_seq: int | None = None,
) -> AuditIdentity | None:
    """Honor an explicit view, optionally replaying it before a historical decision."""
    view = read_logbook(directory) if logbook is None else logbook
    rows = view.current
    if before_seq is not None:
        # Filtering current rows by seq would retain later amendments and retractions.
        entries = [entry for entry in view.entries if entry.seq < before_seq]
        rows, _ = _apply(entries, [entry.seq for entry in entries])
    current = tuple(row.entry for row in rows if not row.retracted)
    # A later non-evidence treatment of 1.1 must not hide the identity the manifest verified.
    points = (
        entry
        for entry in reversed(current)
        if isinstance(entry, ItemReviewed)
        and entry.item_id == "1.1"
        and entry.phase_id == "phase-1"
        and entry.basis == "evidence"
    )
    for point in points:
        if identity := _identity_from_point(directory, project, point):
            return identity
    for entry in reversed(current):
        if isinstance(entry, LiveRead) and (
            identity := _identity_from_saved_run(directory, project, entry)
        ):
            return identity
    return None
