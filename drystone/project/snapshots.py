"""Project-scoped, sealed evidence snapshots."""

from __future__ import annotations

import json
import os
import platform
import shutil
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from drystone.ai.config import load_signing_config
from drystone.audit.instance_access_archive import INVENTORY_KEY_NAMES
from drystone.audit.integrity import verify_snapshot, write_hashes
from drystone.audit.raw import RawApiRecorder
from drystone.audit.signing import sign_hashes
from drystone.collect import (
    CollectionContext,
    Collector,
    drystone_commit,
    drystone_version,
    run_collectors,
)
from drystone.collect.aws import Ec2ImagesCollector, default_collectors
from drystone.collect.aws.ec2_images import INSTANCE_IMAGES, INSTANCE_INVENTORY
from drystone.collect.base import ProgressCallback
from drystone.core.evidence import (
    EvidenceEntry,
    EvidenceSnapshot,
    SnapshotManifest,
    load_snapshot,
    save_snapshot,
)
from drystone.facts.inventory import InventoryProposal
from drystone.logbook.citations import SnapshotCitation, _read_regular
from drystone.logbook.models import SnapshotCollected
from drystone.logbook.store import LogbookView, append, read_logbook


@dataclass(frozen=True)
class SnapshotSigningResult:
    status: Literal["signed", "not requested", "failed"]
    message: str | None = None


@dataclass(frozen=True)
class SnapshotResult:
    name: str
    snapshot: EvidenceSnapshot
    signing: SnapshotSigningResult
    inventory_proposal: InventoryProposal | None = None

    def __iter__(self):
        # Preserve the original two-value unpacking contract while exposing signing status.
        yield self.name
        yield self.snapshot


class SnapshotView(dict[tuple[str, str], tuple[EvidenceEntry, str]]):
    """Combined evidence entries plus all snapshot names in the current family."""

    def __init__(self, entries, snapshot_names=()):
        super().__init__(entries)
        self.snapshot_names = frozenset(snapshot_names)


@dataclass(frozen=True)
class SnapshotInfo:
    name: str
    kind: str | None
    parent: str | None
    regions: tuple[str, ...]
    root_hash: str | None
    started_at: datetime | None
    problem: str | None = None


def _private_tree(root: Path) -> None:
    for item in root.rglob("*"):
        os.chmod(item, 0o700 if item.is_dir() else 0o600)
    os.chmod(root, 0o700)


def take_snapshot(
    project_directory: Path,
    context: CollectionContext,
    *,
    collectors: Iterable[Collector] | None = None,
    signing_key: str | None = None,
    kind: str = "full",
    parent: str | None = None,
    only: frozenset[tuple[Collector, str]] | None = None,
    inventory_snapshot: str | None = None,
    progress: ProgressCallback | None = None,
) -> SnapshotResult:
    """Collect to private staging, seal, then publish one immutable project snapshot."""
    if kind not in {"full", "complement", "inventory"}:
        raise ValueError("kind must be 'full', 'complement', or 'inventory'")
    if kind == "complement" and not parent:
        raise ValueError("complement requires a parent snapshot name")
    if kind != "complement" and parent is not None:
        raise ValueError(f"{kind} snapshot cannot have a parent")
    if inventory_snapshot is not None and kind != "full":
        raise ValueError("only a full snapshot can link an inventory snapshot")
    project = Path(project_directory)
    snapshots = project / "snapshots"
    if snapshots.is_symlink():
        raise ValueError("snapshots directory must not be a symlink")
    snapshots.mkdir(mode=0o700, exist_ok=True)
    os.chmod(snapshots, 0o700)
    now = datetime.now(UTC)
    stem = f"{context.account_id}-{now.strftime('%Y%m%dT%H%M%S%fZ')}"
    name = stem
    suffix = 0
    while (snapshots / name).exists():
        suffix += 1
        name = f"{stem}-{suffix:03d}"
    staging = Path(tempfile.mkdtemp(prefix=f".staging-{name}-", dir=project))
    snapshot_staging = staging / "snapshot"
    target = snapshots / name
    published = False
    try:
        recorder = RawApiRecorder(
            staging, clock=lambda: datetime.now(UTC), version=drystone_version()
        )
        ctx = replace(context, output_name=name, raw_recorder=recorder)
        inventory_proposal = None
        if kind == "inventory":
            if collectors is not None or only is not None:
                raise ValueError(
                    "inventory snapshots use collect_inventory without collector filters"
                )
            from drystone.collect.aws.inventory import collect_inventory

            started_at = ctx.clock()
            entries, inventory_proposal = collect_inventory(ctx, progress=progress)
            finished_at = ctx.clock()
            regions = inventory_proposal.enabled_regions
            manifest = SnapshotManifest(
                account_id=ctx.account_id,
                partition=ctx.partition,
                regions=regions,
                started_at=started_at,
                finished_at=finished_at,
                drystone_version=drystone_version(),
                collected_by=ctx.collected_by,
                profile=ctx.profile,
                schema_version=2,
                host="<redacted>" if ctx.redact_host else platform.node(),
                drystone_commit=drystone_commit(),
                parameters={
                    "regions": list(regions),
                    "output": name,
                    "kind": "inventory",
                    INVENTORY_KEY_NAMES: True,
                },
            )
            snapshot = EvidenceSnapshot(manifest=manifest, entries=entries)
        else:
            collector_list = tuple(default_collectors() if collectors is None else collectors)
            if inventory_snapshot is not None and not any(
                INSTANCE_IMAGES in collector.produces for collector in collector_list
            ):
                images = _linked_image_collector(project, inventory_snapshot, ctx)
                if images is not None:
                    collector_list += (images,)
            snapshot = run_collectors(ctx, collector_list, progress=progress, only=only)
            if kind == "full":
                manifest = snapshot.manifest.model_copy(
                    update={"parameters": {**snapshot.manifest.parameters, "kind": "full"}}
                )
                snapshot = snapshot.model_copy(update={"manifest": manifest})
        if kind == "complement":
            manifest = snapshot.manifest.model_copy(
                update={
                    "parameters": {
                        **snapshot.manifest.parameters,
                        "kind": "complement",
                        "parent": parent,
                    }
                }
            )
            snapshot = snapshot.model_copy(update={"manifest": manifest})
        if inventory_snapshot is not None:
            manifest = snapshot.manifest.model_copy(
                update={
                    "parameters": {
                        **snapshot.manifest.parameters,
                        "inventory_snapshot": inventory_snapshot,
                    }
                }
            )
            snapshot = snapshot.model_copy(update={"manifest": manifest})
        save_snapshot(snapshot, snapshot_staging)
        recorder.write_index()
        raw = staging / "raw"
        if raw.exists():
            shutil.move(str(raw), str(snapshot_staging / "raw"))
        hashes = write_hashes(snapshot_staging)
        signing_result = SnapshotSigningResult("not requested")
        try:
            signing = load_signing_config()
        except Exception as exc:  # noqa: BLE001 - preserve evidence despite config failure
            signing_result = SnapshotSigningResult("failed", str(exc))
        else:
            key_id = (
                signing_key
                if signing_key is not None
                else (signing.key_id if signing.method == "gpg" else None)
            )
            if key_id is not None or signing.method == "gpg":
                try:
                    result = sign_hashes(snapshot_staging, key_id)
                    signing_result = SnapshotSigningResult(
                        "signed" if result.ok else "failed",
                        None if result.ok else result.message,
                    )
                except Exception as exc:  # noqa: BLE001 - signing failure is non-fatal
                    signing_result = SnapshotSigningResult("failed", str(exc))
        _private_tree(snapshot_staging)
        os.rename(snapshot_staging, target)
        published = True
        shutil.rmtree(staging, ignore_errors=True)
        event = {
            "type": "snapshot_collected",
            "snapshot": name,
            "kind": kind,
            "parent": parent,
            "regions": list(snapshot.manifest.regions),
            "root_hash": hashes.root,
        }
        if inventory_snapshot is not None:
            event["inventory_snapshot"] = inventory_snapshot
        append(project, event)
        return SnapshotResult(name, snapshot, signing_result, inventory_proposal)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        if published and target.exists():
            shutil.rmtree(target, ignore_errors=True)
        raise


def retry_snapshot(
    project_directory: Path,
    original_name: str,
    context: CollectionContext,
    *,
    collectors: Iterable[Collector] | None = None,
    signing_key: str | None = None,
    progress: ProgressCallback | None = None,
    pairs: frozenset[tuple[str, str]] | None = None,
) -> SnapshotResult:
    """Retry non-collected key/regions in a full snapshot and its complements.

    When `pairs` is given, only those (key, region) pairs are retried.
    """
    project = Path(project_directory)
    original_path = project / "snapshots" / original_name
    full = load_snapshot(original_path)
    if full.manifest.parameters.get("kind", "full") != "full":
        raise ValueError("retry parent must name a full snapshot")
    logbook = read_logbook(project)
    complements = []
    for entry in logbook.entries:
        if (
            entry.type == "snapshot_collected"
            and getattr(entry, "kind", "full") == "complement"
            and getattr(entry, "parent", None) == original_name
        ):
            complements.append(
                (entry.snapshot, load_snapshot(project / "snapshots" / entry.snapshot))
            )
    current = combined_snapshot(full, complements)
    failed_pairs = {
        key_pair for key_pair, (entry, _) in current.items() if entry.status.value != "collected"
    }
    if pairs is not None:
        failed_pairs = {pair for pair in failed_pairs if pair in pairs}
    if not failed_pairs:
        raise ValueError("no failed evidence to retry")
    regions = tuple(dict.fromkeys(region for _, region in failed_pairs if region != "global"))
    context = replace(context, regions=regions)
    collector_list = tuple(default_collectors() if collectors is None else collectors)
    if any(key == INSTANCE_IMAGES for key, _ in failed_pairs) and not any(
        INSTANCE_IMAGES in collector.produces for collector in collector_list
    ):
        inventory_name = full.manifest.parameters.get("inventory_snapshot")
        images = _linked_image_collector(project, inventory_name, context)
        collector_list += (images if images is not None else Ec2ImagesCollector({}),)
    retry_selection: set[tuple[Collector, str]] = set()
    for key, region in failed_pairs:
        owners = [collector for collector in collector_list if key in collector.produces]
        if not owners:
            raise ValueError(f"no collector declares failed evidence key {key!r}")
        if len(owners) > 1:
            raise ValueError(f"multiple collectors declare failed evidence key {key!r}")
        retry_selection.add((owners[0], region))
    return take_snapshot(
        project_directory,
        context,
        collectors=collector_list,
        signing_key=signing_key,
        kind="complement",
        parent=original_name,
        only=frozenset(retry_selection),
        progress=progress,
    )


def combined_snapshot(
    full: EvidenceSnapshot, complements: Iterable[tuple[str, EvidenceSnapshot]]
) -> dict[tuple[str, str], tuple[EvidenceEntry, str]]:
    """Combine one full snapshot and complements, retaining provenance per entry."""
    full_name = str(full.manifest.parameters.get("output", ""))
    complement_list = tuple(complements)
    selected = {
        (entry.key, entry.region): (entry, full_name, full.manifest.started_at)
        for entry in full.entries
    }
    for name, snapshot in complement_list:
        for entry in snapshot.entries:
            key = (entry.key, entry.region)
            old = selected.get(key)
            entry_collected = entry.status.value == "collected"
            old_collected = old is not None and old[0].status.value == "collected"
            same_kind = old is not None and entry_collected == old_collected
            if (
                old is None
                or (entry_collected and not old_collected)
                or (same_kind and snapshot.manifest.started_at >= old[2])
            ):
                selected[key] = (entry, name, snapshot.manifest.started_at)
    names = {full_name, *(name for name, _ in complement_list)} - {""}
    return SnapshotView({key: (entry, name) for key, (entry, name, _) in selected.items()}, names)


def list_snapshots(project_directory: Path) -> tuple[SnapshotInfo, ...]:
    root = Path(project_directory) / "snapshots"
    if not root.exists():
        return ()
    result = []
    for directory in sorted(root.iterdir()):
        if not directory.is_dir() and not directory.is_symlink():
            continue
        if directory.is_symlink():
            result.append(
                SnapshotInfo(
                    directory.name, None, None, (), None, None, "snapshot directory is a symlink"
                )
            )
            continue
        try:
            snapshot = load_snapshot(directory)
            report = verify_snapshot(directory)
            if not report.ok:
                raise ValueError("snapshot integrity verification failed")
            params = snapshot.manifest.parameters
            hashes = json.loads((directory / "hashes.json").read_text(encoding="utf-8"))
            result.append(
                SnapshotInfo(
                    directory.name,
                    params.get("kind", "full"),
                    params.get("parent"),
                    snapshot.manifest.regions,
                    hashes.get("root"),
                    snapshot.manifest.started_at,
                )
            )
        except Exception as exc:  # corrupted local snapshots are surfaced, not fatal to listing
            result.append(SnapshotInfo(directory.name, None, None, (), None, None, str(exc)))
    return tuple(result)


def _current_full_entry(view: LogbookView) -> SnapshotCollected | None:
    return max(
        (
            entry
            for entry in view.entries
            if isinstance(entry, SnapshotCollected) and entry.kind == "full"
        ),
        key=lambda entry: (entry.captured_at or entry.ts, entry.seq),
        default=None,
    )


@dataclass(frozen=True)
class RegionalInventoryEvidence:
    region: str
    status: str
    entry: EvidenceEntry | None = None


@dataclass(frozen=True)
class LinkedInventoryEvidence:
    snapshot: str | None = None
    regions: tuple[RegionalInventoryEvidence, ...] = ()
    reason: str | None = None
    tracks_instance_key_names: bool = False


def _scoped_manifest(
    directory: Path, source: SnapshotCitation, *, account_id: str, partition: str
) -> SnapshotManifest:
    raw = _read_regular(directory, ("snapshots", source.snapshot, "manifest.json"))
    manifest = SnapshotManifest.model_validate_json(raw)
    if (manifest.account_id, manifest.partition) != (account_id, partition):
        raise ValueError("manifest account or partition mismatch")
    return manifest


def _capture_entry(directory: Path, source: SnapshotCitation) -> EvidenceEntry:
    parts = (
        "snapshots",
        source.snapshot,
        "evidence",
        *source.key.split("/"),
        f"{source.region}.json",
    )
    entry = EvidenceEntry.model_validate_json(_read_regular(directory, parts))
    if (entry.key, entry.region) != (source.key, source.region):
        raise ValueError("entry does not match its citation")
    return entry


def _verify_capture_time(entry: EvidenceEntry, manifest: SnapshotManifest) -> None:
    if not manifest.started_at <= entry.collected_at <= manifest.finished_at:
        raise ValueError("entry collection time is outside its capture")


def _linked_image_collector(directory, name, ctx):
    """Bind the dependent collector to the same sealed inventory on capture and retry."""
    if not isinstance(name, str):
        return None
    try:
        source = SnapshotCitation(snapshot=name, key=INSTANCE_INVENTORY, region="global")
        manifest = _scoped_manifest(
            directory, source, account_id=ctx.account_id, partition=ctx.partition
        )
        if manifest.parameters.get("kind") != "inventory":
            return None
    except (OSError, ValueError, RecursionError):
        return None
    inventory = {}
    for region in set(ctx.regions).intersection(manifest.regions):
        try:
            entry = _capture_entry(directory, source.model_copy(update={"region": region}))
            _verify_capture_time(entry, manifest)
        except (OSError, ValueError, RecursionError):
            continue
        inventory[region] = entry
    return Ec2ImagesCollector(inventory)


def current_linked_inventory(
    directory: Path, key: str, *, account_id: str, partition: str
) -> LinkedInventoryEvidence:
    """Read one regional key from the current full capture's exact inventory link.

    Do not use the combined view: a later entry can win there, and failures in
    unrelated evidence must not hide a readable regional inventory record.
    """
    full = _current_full_entry(read_logbook(directory))
    if full is None:
        return LinkedInventoryEvidence(reason="No current full snapshot.")

    def manifest(name: str) -> SnapshotManifest:
        source = SnapshotCitation(snapshot=name, key=key, region="global")
        return _scoped_manifest(directory, source, account_id=account_id, partition=partition)

    try:
        full_manifest = manifest(full.snapshot)
        if full_manifest.parameters.get("kind", "full") != "full":
            raise ValueError("not a full snapshot")
        if full_manifest.parameters.get("inventory_snapshot") != full.inventory_snapshot:
            raise ValueError("inventory link does not match the logbook")
    except (OSError, ValueError, RecursionError):
        return LinkedInventoryEvidence(reason="Current full snapshot scope could not be verified.")

    name = full.inventory_snapshot
    if name is None:
        return LinkedInventoryEvidence(
            reason="No inventory is linked to the current full snapshot."
        )
    try:
        inventory = manifest(name)
        if inventory.parameters.get("kind") != "inventory":
            raise ValueError("not an inventory snapshot")
    except (OSError, ValueError, RecursionError):
        return LinkedInventoryEvidence(reason="Linked inventory could not be verified.")

    regions = []
    for region in sorted(full_manifest.regions):
        if region not in inventory.regions:
            regions.append(RegionalInventoryEvidence(region, "not_collected"))
            continue
        source = SnapshotCitation(snapshot=name, key=key, region=region)
        try:
            entry = _capture_entry(directory, source)
            _verify_capture_time(entry, inventory)
        except FileNotFoundError:
            regions.append(RegionalInventoryEvidence(region, "not_collected"))
        except (OSError, ValueError, RecursionError):
            regions.append(RegionalInventoryEvidence(region, "unverified_source"))
        else:
            regions.append(RegionalInventoryEvidence(region, entry.status.value, entry))
    return LinkedInventoryEvidence(
        name,
        tuple(regions),
        tracks_instance_key_names=inventory.parameters.get(INVENTORY_KEY_NAMES) is True,
    )


@dataclass(frozen=True)
class RegionalCaptureEvidence:
    region: str
    status: str
    entry: EvidenceEntry | None = None
    snapshot: str | None = None


def current_account_inventory_sources(
    directory: Path,
    *,
    account_id: str,
    partition: str,
    global_keys: Iterable[str],
    regional_keys: Iterable[str],
) -> tuple[tuple[str, ...], dict[tuple[str, str], RegionalCaptureEvidence]]:
    """Use the exact linked inventory, including enabled regions outside the full scope.

    Before a full capture, read the latest inventory. Older full captures may
    instead embed their inventory. Do not overlay captures or hide good entries
    when an unrelated entry is unreadable.
    """
    view = read_logbook(directory)
    full = _current_full_entry(view)
    event = full or next(
        (
            event
            for event in reversed(view.entries)
            if isinstance(event, SnapshotCollected) and event.kind == "inventory"
        ),
        None,
    )
    if event is None:
        return (), {}

    def manifest(name):
        return _scoped_manifest(
            directory,
            SnapshotCitation(snapshot=name, key="inventory/regions", region="global"),
            account_id=account_id,
            partition=partition,
        )

    try:
        name = event.snapshot
        capture = manifest(name)
        if capture.parameters.get("kind", "full") != event.kind:
            raise ValueError("snapshot kind does not match the logbook")
        if capture.parameters.get("inventory_snapshot") != event.inventory_snapshot:
            raise ValueError("inventory link does not match the logbook")
        if full and full.inventory_snapshot is not None:
            name = full.inventory_snapshot
            capture = manifest(name)
            if capture.parameters.get("kind") != "inventory":
                raise ValueError("linked snapshot is not an inventory")
    except (OSError, ValueError, RecursionError):
        return (), {}

    def read(key, region):
        try:
            entry = _capture_entry(
                directory, SnapshotCitation(snapshot=name, key=key, region=region)
            )
            _verify_capture_time(entry, capture)
        except FileNotFoundError:
            return RegionalCaptureEvidence(region, "not_collected")
        except (OSError, ValueError, RecursionError):
            return RegionalCaptureEvidence(region, "unverified_source")
        return RegionalCaptureEvidence(region, entry.status.value, entry, name)

    regions = tuple(sorted(set(capture.regions) - {"global"}))
    sources = {(key, "global"): read(key, "global") for key in global_keys}
    sources.update(
        {(key, region): read(key, region) for key in regional_keys for region in regions}
    )
    return regions, sources


def _full_manifest(
    directory: Path, event: SnapshotCollected, *, account_id: str, partition: str
) -> SnapshotManifest:
    source = SnapshotCitation(snapshot=event.snapshot, key="inventory/regions", region="global")
    saved = _scoped_manifest(directory, source, account_id=account_id, partition=partition)
    params = saved.parameters
    if (
        params.get("kind", "full") != event.kind
        or params.get("parent") != event.parent
        or params.get("output", event.snapshot) != event.snapshot
    ):
        raise ValueError("snapshot identity or ancestry does not match the logbook")
    return saved


def current_full_capture_regions(
    directory: Path, *, account_id: str, partition: str
) -> tuple[str, ...]:
    """Return the verified full capture scope, without reading any evidence entries."""
    full = _current_full_entry(read_logbook(directory))
    if full is not None:
        try:
            return _full_manifest(
                directory, full, account_id=account_id, partition=partition
            ).regions
        except (OSError, ValueError, RecursionError):
            pass
    return ()


def current_full_regional_sources(
    directory: Path, key: str, *, account_id: str, partition: str, global_key: bool = False
) -> tuple[tuple[RegionalCaptureEvidence, ...], str | None]:
    """Read one key in the current full capture's scope, with verified retry origins."""
    logbook = read_logbook(directory)
    full = _current_full_entry(logbook)
    if full is None:
        return (), "No current full snapshot."

    def manifest(event: SnapshotCollected) -> SnapshotManifest:
        return _full_manifest(directory, event, account_id=account_id, partition=partition)

    try:
        confirmed = manifest(full)
    except (OSError, ValueError, RecursionError):
        return (), "Current full snapshot scope could not be verified."

    def read(event, capture, region):
        source = SnapshotCitation(snapshot=event.snapshot, key=key, region=region)
        entry = _capture_entry(directory, source)
        _verify_capture_time(entry, capture)
        return RegionalCaptureEvidence(region, entry.status.value, entry, event.snapshot)

    attempts = []
    for event in logbook.entries:
        if (
            not isinstance(event, SnapshotCollected)
            or event.kind != "complement"
            or event.parent != full.snapshot
        ):
            continue
        try:
            capture = manifest(event)
        except (OSError, ValueError, RecursionError):
            continue
        if capture.started_at >= confirmed.finished_at:
            attempts.append((event, capture))
    attempts.sort(key=lambda pair: pair[1].started_at, reverse=True)

    regions = []
    for region in ("global",) if global_key else sorted(confirmed.regions):
        try:
            selected = read(full, confirmed, region)
        except FileNotFoundError:
            selected = RegionalCaptureEvidence(region, "not_collected")
        except (OSError, ValueError, RecursionError):
            selected = RegionalCaptureEvidence(region, "unverified_source")
        if selected.entry is not None and selected.status != "collected":
            # Prefer a successful scoped retry; otherwise keep the latest readable gap.
            for event, capture in attempts:
                if not global_key and region not in capture.regions:
                    continue
                try:
                    candidate = read(event, capture, region)
                except (OSError, ValueError, RecursionError):
                    continue
                if candidate.status == "collected":
                    selected = candidate
                    break
                if selected.snapshot == full.snapshot:
                    selected = candidate
        regions.append(selected)
    return tuple(regions), None


def current_full_collected_global_sources(
    directory: Path, key: str, *, account_id: str, partition: str
) -> tuple[tuple[EvidenceEntry, str], ...]:
    """Read collected global sources in the full capture and its direct retries, newest first.

    Never source a global key from the linked inventory. Read only the requested
    evidence and its origin manifest so unrelated corruption cannot block it.
    Keep all successful attempts so callers can detect conflicting evidence;
    an unreadable or mismatched candidate is not silently replaced by another.
    """
    logbook = read_logbook(directory)
    full = _current_full_entry(logbook)
    if full is None:
        return ()
    attempts = (
        full,
        *(
            event
            for event in logbook.entries
            if isinstance(event, SnapshotCollected)
            and event.kind == "complement"
            and event.parent == full.snapshot
        ),
    )
    candidates = []
    for event in attempts:
        try:
            source = SnapshotCitation(snapshot=event.snapshot, key=key, region="global")
            try:
                entry = _capture_entry(directory, source)
            except FileNotFoundError:
                continue
            manifest = _scoped_manifest(
                directory, source, account_id=account_id, partition=partition
            )
            params = manifest.parameters
            if params.get("kind", "full") != event.kind or params.get("parent") != event.parent:
                return ()
            _verify_capture_time(entry, manifest)
        except (OSError, ValueError, RecursionError):
            return ()
        if entry.status.value == "collected":
            candidates.append((manifest.started_at, entry, source.snapshot))
    candidates.sort(key=lambda candidate: candidate[0], reverse=True)
    return tuple((entry, snapshot) for _, entry, snapshot in candidates)


def current_snapshot(
    project_directory: Path,
) -> SnapshotView | None:
    view = read_logbook(Path(project_directory))
    full_entry = _current_full_entry(view)
    if full_entry is None:
        return None
    full = load_snapshot(Path(project_directory) / "snapshots" / full_entry.snapshot)
    complements = []
    for entry in view.entries:
        if (
            entry.type == "snapshot_collected"
            and getattr(entry, "kind", "full") == "complement"
            and getattr(entry, "parent", None) == full_entry.snapshot
        ):
            complements.append(
                (
                    entry.snapshot,
                    load_snapshot(Path(project_directory) / "snapshots" / entry.snapshot),
                )
            )
    inventory_name = getattr(full_entry, "inventory_snapshot", None)
    if inventory_name:
        inventory = load_snapshot(Path(project_directory) / "snapshots" / inventory_name)
        return combined_snapshot(
            inventory,
            ((full_entry.snapshot, full), *complements),
        )
    return combined_snapshot(full, complements)
