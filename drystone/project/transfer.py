"""Encrypted, integrity-checked evidence-snapshot transfer (terminal-only seam)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from drystone.audit.integrity import verify_snapshot
from drystone.core.evidence import load_snapshot
from drystone.logbook.models import SnapshotCollected
from drystone.logbook.store import append, read_logbook
from drystone.mcp.i18n import engine_text
from drystone.project.models import NO_FRAMEWORK, ProjectModel, resolve_project_language, slugify
from drystone.project.revalidation import apply_new_snapshot
from drystone.project.snapshots import _current_full_entry, current_snapshot
from drystone.project.store import ProjectError, create_project, projects_dir

MAX_BYTES = 1_000_000_000
MAX_FILES = 50_000
# Tar headers, padding and optional PAX headers for at most MAX_FILES entries.
MAX_TAR_OVERHEAD = 4 * 1024 * (MAX_FILES + 1)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")


_CLOCK_SKEW = timedelta(minutes=5)


class TransferError(ValueError):
    """A transfer refusal with an engine-owned message key and interpolated values."""

    def __init__(self, key: str, **values: object):
        self.key = key
        self.values = values
        super().__init__(engine_text(key, **values))


class GpgCipher:
    """Only gpg's own interactive prompt receives a passphrase."""

    def encrypt(self, source: BinaryIO, destination: Path) -> None:
        self._run(["--symmetric", "--cipher-algo", "AES256", "--output", str(destination)], source)

    def decrypt(self, source: Path, destination: BinaryIO) -> None:
        """Drain gpg's stdout through the importer's size-bounded writer."""
        status_read, status_write = os.pipe()
        try:
            process = subprocess.Popen(
                ["gpg", "--no-options", "--status-fd", str(status_write), "--decrypt", str(source)],
                stdout=subprocess.PIPE,
                pass_fds=(status_write,),
            )
        except FileNotFoundError as exc:
            os.close(status_read)
            raise TransferError("transfer.gpg_missing") from exc
        finally:
            os.close(status_write)
        status: list[bytes] = []
        reader = threading.Thread(target=_drain, args=(status_read, status), daemon=True)
        reader.start()
        try:
            assert process.stdout is not None
            for chunk in iter(lambda: process.stdout.read(1024 * 1024), b""):
                destination.write(chunk)
            if process.wait():
                raise TransferError("transfer.gpg_failed")
            reader.join()
            require_symmetric_decryption(b"".join(status).decode(errors="replace"))
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise
        finally:
            reader.join(timeout=5)
            if process.stdout is not None:
                process.stdout.close()

    @staticmethod
    def _run(args: list[str], source: BinaryIO | None = None) -> None:
        try:
            result = subprocess.run(["gpg", "--no-options", *args], stdin=source, check=False)
        except FileNotFoundError as exc:
            raise TransferError("transfer.gpg_missing") from exc
        if result.returncode:
            raise TransferError("transfer.gpg_failed")


def _drain(fd: int, sink: list[bytes]) -> None:
    with os.fdopen(fd, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            if sum(map(len, sink)) < 1024 * 1024:
                sink.append(chunk)


def require_symmetric_decryption(status: str) -> None:
    """Accept only passphrase (symmetric) encryption that gpg decrypted with integrity.

    A plaintext OpenPGP literal packet decrypts with no passphrase at all, so without
    this check anyone could hand over a file that skips the passphrase entirely.
    """
    keywords = {
        line.split()[1]
        for line in status.splitlines()
        if line.startswith("[GNUPG:] ") and len(line.split()) > 1
    }
    if (
        "ENC_TO" in keywords
        or "DECRYPTION_FAILED" in keywords
        or not {"BEGIN_DECRYPTION", "DECRYPTION_OKAY"} <= keywords
    ):
        raise TransferError("transfer.not_passphrase_encrypted")


@dataclass(frozen=True)
class ImportResult:
    imported: tuple[str, ...]
    skipped: tuple[str, ...]


def _family(project: Path, name: str | None) -> tuple[list[dict], dict]:
    entries = [e for e in read_logbook(project).entries if isinstance(e, SnapshotCollected)]
    full = max(
        (e for e in entries if e.kind == "full" and (name is None or e.snapshot == name)),
        key=lambda e: (e.captured_at or e.ts, e.seq),
        default=None,
    )
    if full is None:
        raise TransferError("transfer.no_finished_full")
    inventory = [
        e for e in entries if e.kind == "inventory" and e.snapshot == full.inventory_snapshot
    ]
    if full.inventory_snapshot and len(inventory) != 1:
        raise TransferError("transfer.inventory_missing")
    selected = [
        *inventory,
        full,
        *[e for e in entries if e.kind == "complement" and e.parent == full.snapshot],
    ]
    if len({e.snapshot for e in selected}) != len(selected):
        raise TransferError("transfer.duplicate_records")
    descriptor = {
        "format_version": 1,
        "account_id": None,
        "partition": None,
        "regions": [],
        "snapshots": [],
    }
    for event in selected:
        folder = project / "snapshots" / event.snapshot
        if not _NAME.fullmatch(event.snapshot) or not folder.is_dir() or folder.is_symlink():
            raise TransferError("transfer.unfinished")
        if not verify_snapshot(folder).ok:
            raise TransferError("transfer.integrity_failed")
        manifest = load_snapshot(folder).manifest
        if (manifest.parameters.get("kind", "full"), manifest.parameters.get("parent")) != (
            event.kind,
            event.parent,
        ) or (
            event.kind == "full"
            and manifest.parameters.get("inventory_snapshot") != full.inventory_snapshot
        ):
            raise TransferError("transfer.role_mismatch")
        identity = (manifest.account_id, manifest.partition)
        if descriptor["account_id"] is None:
            descriptor["account_id"], descriptor["partition"] = identity
        if identity != (descriptor["account_id"], descriptor["partition"]):
            raise TransferError("transfer.identity_mismatch")
        if event.kind == "full":
            # The inventory spans all enabled regions; only the full records
            # the auditor's confirmed project scope.
            descriptor["regions"] = list(manifest.regions)
        descriptor["snapshots"].append(
            {
                "name": event.snapshot,
                "role": event.kind,
                "parent": event.parent,
                "inventory_snapshot": event.inventory_snapshot,
                "captured_at": manifest.started_at.isoformat(),
            }
        )
    return descriptor["snapshots"], descriptor


def export(
    project: Path,
    snapshot: str | None = None,
    destination: Path | None = None,
    cipher=None,
    account_id: str | None = None,
    partition: str | None = None,
) -> Path:
    """Encrypt a selected finished family without ever storing a plaintext archive."""
    project = Path(project)
    selected, descriptor = _family(project, snapshot)
    if (account_id is not None and account_id != descriptor["account_id"]) or (
        partition is not None and partition != descriptor["partition"]
    ):
        raise TransferError("transfer.identity_mismatch")
    cipher = cipher if cipher is not None else GpgCipher()
    destination = (
        Path(destination)
        if destination is not None
        else Path(f"{project.name}-{selected[-1]['name']}.tar.gpg")
    )
    if destination.exists() or destination.is_symlink():
        raise TransferError("transfer.output_exists", path=destination)
    fd, temporary = tempfile.mkstemp(prefix=".snapshot-export-", dir=destination.parent)
    os.close(fd)
    temporary = Path(temporary)
    read_fd, write_fd = os.pipe()
    failure: list[BaseException] = []

    def pack() -> None:
        try:
            with (
                os.fdopen(write_fd, "wb") as stream,
                tarfile.open(fileobj=stream, mode="w|") as archive,
            ):
                payload = json.dumps(descriptor, separators=(",", ":")).encode()
                import io

                header = tarfile.TarInfo("descriptor.json")
                header.size = len(payload)
                archive.addfile(header, io.BytesIO(payload))
                for entry in selected:
                    folder = project / "snapshots" / entry["name"]
                    archive.add(
                        folder,
                        arcname=f"snapshots/{entry['name']}",
                        recursive=True,
                        filter=_regular_only,
                    )
        except BaseException as exc:
            failure.append(exc)
            try:
                os.close(write_fd)
            except OSError:
                pass

    worker = threading.Thread(target=pack, daemon=True)
    worker.start()
    try:
        with os.fdopen(read_fd, "rb") as stream:
            cipher.encrypt(stream, temporary)
            # Always drain the pipe: a fake or interrupted cipher might not read it.
            while stream.read(1024 * 1024):
                pass
        worker.join()
        if failure:
            raise TransferError("transfer.pack_failed") from failure[0]
        os.chmod(temporary, 0o600)
        if destination.exists() or destination.is_symlink():
            raise TransferError("transfer.output_exists", path=destination)
        os.rename(temporary, destination)
        return destination
    finally:
        if worker.is_alive():
            worker.join()
        temporary.unlink(missing_ok=True)


def _regular_only(info: tarfile.TarInfo) -> tarfile.TarInfo:
    if not (info.isfile() or info.isdir()):
        raise TransferError("transfer.unsafe_file")
    return info


def _unpack(archive_path: Path, staging: Path) -> dict:
    seen: set[str] = set()
    size = 0
    files = 0
    try:
        archive = tarfile.open(archive_path, "r:")
    except tarfile.TarError as exc:
        raise TransferError("transfer.invalid_archive") from exc
    with archive:
        for member in archive:
            path = PurePosixPath(member.name)
            parts = member.name.split("/")
            if (
                path.is_absolute()
                or any(p in ("", ".", "..") for p in parts)
                or "\\" in member.name
                or member.name in seen
            ):
                raise TransferError("transfer.unsafe_path")
            seen.add(member.name)
            # Directories consume inodes too: a directory-only archive must not
            # bypass the file-count bound before descriptor validation.
            if len(seen) > MAX_FILES:
                raise TransferError("transfer.archive_limit")
            if member.name == "descriptor.json":
                if not member.isfile() or member.size > 65536:
                    raise TransferError("transfer.invalid_descriptor")
            elif parts[0] == "snapshots" and (
                len(parts) == 1
                or (
                    len(parts) >= 2
                    and _NAME.fullmatch(parts[1])
                    and (
                        len(parts) == 2
                        or parts[2]
                        in {"manifest.json", "hashes.json", "hashes.json.sig", "evidence", "raw"}
                    )
                    and (len(parts) <= 3 or parts[2] in {"evidence", "raw"})
                )
            ):
                pass
            else:
                raise TransferError("transfer.outside_layout")
            if not (member.isfile() or member.isdir()):
                raise TransferError("transfer.unsafe_entry")
            if member.isfile():
                files += 1
                size += member.size
                if size > MAX_BYTES or files > MAX_FILES:
                    raise TransferError("transfer.archive_limit")
            destination = staging.joinpath(*parts)
            if member.isdir():
                destination.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if destination.exists():
                    raise TransferError("transfer.duplicate_entry")
                with archive.extractfile(member) as source, destination.open("xb") as output:
                    shutil.copyfileobj(source, output, 1024 * 1024)
                os.chmod(destination, 0o600)
    try:
        return json.loads((staging / "descriptor.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TransferError("transfer.invalid_descriptor") from exc


def _validate(staging: Path, descriptor: dict, account_id: str, partition: str) -> list[dict]:
    if (
        not isinstance(descriptor, dict)
        or set(descriptor) != {"format_version", "account_id", "partition", "regions", "snapshots"}
        or descriptor["format_version"] != 1
    ):
        raise TransferError("transfer.unsupported_descriptor")
    if (descriptor["account_id"], descriptor["partition"]) != (account_id, partition):
        raise TransferError("transfer.account_partition_mismatch")
    entries = descriptor["snapshots"]
    if not isinstance(entries, list) or not entries or not isinstance(descriptor["regions"], list):
        raise TransferError("transfer.invalid_list")
    root = staging / "snapshots"
    if not root.is_dir() or {p.name for p in root.iterdir()} != {
        e.get("name") for e in entries if isinstance(e, dict)
    }:
        raise TransferError("transfer.folder_mismatch")
    names = set()
    fulls = []
    full_regions: tuple[str, ...] = ()
    inventories = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {
            "name",
            "role",
            "parent",
            "inventory_snapshot",
            "captured_at",
        }:
            raise TransferError("transfer.invalid_record")
        name = entry["name"]
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name in names:
            raise TransferError("transfer.invalid_name")
        names.add(name)
        folder = root / name
        if not folder.is_dir() or not verify_snapshot(folder).ok:
            raise TransferError("transfer.integrity_failed")
        manifest = load_snapshot(folder).manifest
        if (manifest.account_id, manifest.partition) != (account_id, partition):
            raise TransferError("transfer.identity_mismatch")
        # Capture times order snapshots; a future time would pin the import as current.
        if (
            manifest.started_at > manifest.finished_at
            or manifest.finished_at > datetime.now(UTC) + _CLOCK_SKEW
        ):
            raise TransferError("transfer.capture_time_invalid")
        if (entry["role"], entry["parent"], entry["captured_at"]) != (
            manifest.parameters.get("kind", "full"),
            manifest.parameters.get("parent"),
            manifest.started_at.isoformat(),
        ) or entry["inventory_snapshot"] != manifest.parameters.get("inventory_snapshot"):
            raise TransferError("transfer.descriptor_mismatch")
        if entry["role"] == "full":
            fulls.append(entry)
            full_regions = manifest.regions
        elif entry["role"] == "inventory":
            inventories.append(entry)
        elif entry["role"] != "complement":
            raise TransferError("transfer.invalid_role")
    if (
        len(fulls) != 1
        or len(inventories) > 1
        or (fulls[0]["inventory_snapshot"] != (inventories[0]["name"] if inventories else None))
        or any(e["parent"] != fulls[0]["name"] for e in entries if e["role"] == "complement")
    ):
        raise TransferError("transfer.family_mismatch")
    if sorted(set(descriptor["regions"])) != sorted(set(full_regions)):
        raise TransferError("transfer.regions_mismatch")
    return entries


def _remove_empty_root(root: Path) -> None:
    """Restore an absent projects root on rollback without deleting concurrent projects."""
    try:
        root.rmdir()
    except OSError:
        pass


class _BoundedArchiveWriter:
    """Reject decompression expansion before writing past the archive limit."""

    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self.remaining = MAX_BYTES + MAX_TAR_OVERHEAD

    def write(self, data: bytes) -> int:
        if len(data) > self.remaining:
            raise TransferError("transfer.archive_limit")
        written = self.stream.write(data)
        self.remaining -= written
        return written


def import_snapshot(
    file: Path,
    project: Path | None,
    *,
    account_id: str | None = None,
    partition: str | None = None,
    new: str | None = None,
    base: Path | None = None,
    cipher=None,
) -> ImportResult:
    """Verify before publishing; optionally create an offline project without STS."""
    if (project is None) == (new is None):
        raise TransferError("transfer.invalid_target")
    project = Path(project) if project is not None else None
    cipher = cipher if cipher is not None else GpgCipher()
    with (
        tempfile.TemporaryDirectory(prefix="drystone-import-") as temporary,
        ExitStack() as rollback,
    ):
        staging = Path(temporary)
        os.chmod(staging, 0o700)
        archive = staging / "decrypted.tar"
        with archive.open("xb") as stream:
            cipher.decrypt(Path(file), _BoundedArchiveWriter(stream))
        descriptor = _unpack(archive, staging)
        archive.unlink()
        identity = descriptor if isinstance(descriptor, dict) else {}
        entries = _validate(
            staging,
            descriptor,
            account_id if project is not None else identity.get("account_id"),
            partition if project is not None else identity.get("partition"),
        )
        if project is None:
            try:
                slug = slugify(new)
            except ValueError as exc:
                raise TransferError("transfer.invalid_project_name") from exc
            root_directory = projects_dir(base)
            if (root_directory / slug).exists() or (root_directory / slug).is_symlink():
                raise TransferError("transfer.project_exists", name=new)
            now = datetime.now(UTC)
            try:
                record = ProjectModel(
                    slug=slug,
                    name=new,
                    account_id=descriptor["account_id"],
                    partition=descriptor["partition"],
                    regions=tuple(descriptor["regions"]),
                    profile=None,
                    framework=NO_FRAMEWORK,
                    language=resolve_project_language(),
                    imported=True,
                    created_at=now,
                    last_opened_at=now,
                )
            except ValueError as exc:
                raise TransferError("transfer.identity_mismatch") from exc
            if not root_directory.exists():
                rollback.callback(_remove_empty_root, root_directory)
            try:
                project = create_project(record, base=base)
            except (ProjectError, OSError) as exc:
                raise TransferError("transfer.project_creation_failed") from exc
            rollback.callback(shutil.rmtree, project)
        existing = read_logbook(project)
        if existing.problems:
            raise TransferError("transfer.invalid_logbook")
        root = project / "snapshots"
        if root.is_symlink():
            raise TransferError("transfer.unsafe_directory")
        skipped, pending = [], []
        recorded = {e.snapshot: e for e in existing.entries if isinstance(e, SnapshotCollected)}
        for entry in entries:
            name = entry["name"]
            target = root / name
            if name in recorded or target.exists() or target.is_symlink():
                if (
                    name not in recorded
                    or not target.is_dir()
                    or target.is_symlink()
                    or not verify_snapshot(target).ok
                    or (target / "hashes.json").read_bytes()
                    != (staging / "snapshots" / name / "hashes.json").read_bytes()
                ):
                    raise TransferError("transfer.name_conflict")
                skipped.append(name)
            else:
                pending.append(entry)
        if not pending:
            rollback.pop_all()
            return ImportResult((), tuple(skipped))
        before_log = project / "logbook.jsonl"
        original = before_log.read_bytes() if before_log.exists() else None
        before_full = _current_full_entry(existing)
        moved = []
        try:
            root.mkdir(mode=0o700, exist_ok=True)
            for entry in pending:
                target = root / entry["name"]
                os.rename(staging / "snapshots" / entry["name"], target)
                moved.append(target)
            for entry in pending:
                manifest = load_snapshot(root / entry["name"]).manifest
                hashes = json.loads((root / entry["name"] / "hashes.json").read_text())
                append(
                    project,
                    {
                        "type": "snapshot_collected",
                        "snapshot": entry["name"],
                        "kind": entry["role"],
                        "parent": entry["parent"],
                        "inventory_snapshot": entry["inventory_snapshot"],
                        "regions": list(manifest.regions),
                        "root_hash": hashes["root"],
                        "captured_at": manifest.started_at,
                        "imported_at": datetime.now(UTC),
                    },
                )
            after_full = _current_full_entry(read_logbook(project))
            imported_fulls = {e["name"] for e in pending if e["role"] == "full"}
            if (
                after_full is not None
                and after_full.snapshot in imported_fulls
                and (before_full is None or before_full.snapshot != after_full.snapshot)
            ):
                apply_new_snapshot(project, current_snapshot_view=current_snapshot(project))
        except BaseException:
            for target in reversed(moved):
                shutil.rmtree(target)
            if original is None:
                before_log.unlink(missing_ok=True)
            else:
                before_log.write_bytes(original)
            if not any(root.iterdir()):
                root.rmdir()
            raise
        rollback.pop_all()
        return ImportResult(tuple(e["name"] for e in pending), tuple(skipped))
