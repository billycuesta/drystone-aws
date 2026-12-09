"""Snapshot hashing and verification."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from drystone.audit.signing import verify_signature
from drystone.core.files import atomic_write_text

HASHES_FILENAME = "hashes.json"
SIGNATURE_FILENAME = "hashes.json.sig"
EXCLUDED = {HASHES_FILENAME, SIGNATURE_FILENAME}
#: Only flat session logs are derived. Anything else under conversations/ stays inside the
#: perimeter, so the directory cannot hide unauthenticated files or unsafe names.
CONVERSATION_LOG = re.compile(r"[A-Za-z0-9._-]+\.jsonl")
#: Persisted live-read results from existing snapshots are local supplementary artifacts,
#: never evidence; only flat files with that exact name are derived.
LIVE_READ = re.compile(r"read-[0-9]{8}T[0-9]{12}Z-[0-9a-f]{16}\.json")
# Atomic temp of an interrupted live-read persist (see drystone.core.files.atomic_write_text).
LIVE_READ_TEMP = re.compile(
    r"\.read-[0-9]{8}T[0-9]{12}Z-[0-9a-f]{16}\.json\.[0-9]+\.[0-9a-f]{12}\.tmp"
)
#: Directories whose flat derived files are allowed and whose symlinks are never tolerated.
_DERIVED_DIRECTORIES = ("conversations", "live")
#: File manager droppings that appear when someone merely opens the folder; not evidence.
_OS_METADATA_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}


_APPLEDOUBLE_MAGIC = bytes.fromhex("00051607")


def _is_os_metadata(path: Path) -> bool:
    """Exact file manager names, or a ``._*`` file that is a real AppleDouble companion.

    The name alone is attacker-nameable, so a ``._`` file is only skipped when its
    header is the AppleDouble magic number; anything else stays inside the perimeter.
    """
    if path.name in _OS_METADATA_NAMES:
        return True
    if not path.name.startswith("._"):
        return False
    # A real AppleDouble companion always sits next to the file it describes.
    if not (path.parent / path.name[2:]).exists():
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(4) == _APPLEDOUBLE_MAGIC
    except OSError:
        return False


def _ignored_metadata(snapshot_dir: Path) -> list[str]:
    """Metadata files left out of the perimeter, so the exclusion is always visible."""
    return sorted(
        path.relative_to(snapshot_dir).as_posix()
        for path in Path(snapshot_dir).rglob("*")
        if path.is_file() and _is_os_metadata(path)
    )


CATEGORIES = ("manifest", "evidence", "raw", "unexpected files", "root match", "signature")


@dataclass(frozen=True)
class Hashes:
    algorithm: str
    files: dict[str, str]
    root: str

    def to_json(self) -> dict[str, Any]:
        return {"algorithm": self.algorithm, "files": self.files, "root": self.root}


@dataclass(frozen=True)
class VerificationCategory:
    name: str
    ok: bool
    message: str = ""


class HashesUnreadable(ValueError):
    """Raised when hashes.json exists but cannot be parsed as a hash manifest."""


@dataclass(frozen=True)
class VerificationReport:
    root: str | None
    categories: dict[str, VerificationCategory]
    # Cryptographic verification with an identified signing key, not trusted identity.
    signature_valid: bool = False

    @property
    def ok(self) -> bool:
        return all(category.ok for category in self.categories.values())


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _covered_files(snapshot_dir: Path) -> list[Path]:
    files: list[Path] = []
    manifest = snapshot_dir / "manifest.json"
    if manifest.exists():
        files.append(manifest)
    for dirname in ("evidence", "raw"):
        root = snapshot_dir / dirname
        if root.exists():
            files.extend(
                path for path in root.rglob("*") if path.is_file() and not _is_os_metadata(path)
            )
    return sorted(files, key=lambda path: path.relative_to(snapshot_dir).as_posix())


_UNSAFE_NAME = re.compile(r"[\x00-\x1f\x7f]")


def _unsafe_names(snapshot_dir: Path) -> list[str]:
    """Names that would make the ``<hash>  <path>`` root lines ambiguous (a newline)."""
    return sorted(
        path.relative_to(snapshot_dir).as_posix()
        for path in Path(snapshot_dir).rglob("*")
        if _UNSAFE_NAME.search(path.name)
        and not _is_derived_path(path.relative_to(snapshot_dir).as_posix())
    )


def _root_hash(files: dict[str, str]) -> str:
    lines = "".join(f"{files[path]}  {path}\n" for path in sorted(files))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def build_hashes(snapshot_dir: Path) -> Hashes:
    snapshot_dir = Path(snapshot_dir)
    files = {
        path.relative_to(snapshot_dir).as_posix(): _sha256_file(path)
        for path in _covered_files(snapshot_dir)
    }
    return Hashes(algorithm="sha256", files=files, root=_root_hash(files))


def write_hashes(snapshot_dir: Path) -> Hashes:
    hashes = build_hashes(snapshot_dir)
    path = Path(snapshot_dir) / HASHES_FILENAME
    text = json.dumps(hashes.to_json(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    atomic_write_text(path, text)
    return hashes


def _load_recorded(snapshot_dir: Path) -> Hashes | None:
    path = Path(snapshot_dir) / HASHES_FILENAME
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError("expected object")
        algorithm = data["algorithm"]
        files = data["files"]
        root = data["root"]
        if algorithm != "sha256":
            raise ValueError("algorithm must be sha256")
        if not isinstance(files, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in files.items()
        ):
            raise TypeError("files must be an object of string digests")
        if not isinstance(root, str):
            raise TypeError("root must be a string")
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        raise HashesUnreadable(str(exc)) from exc
    return Hashes(algorithm=algorithm, files=dict(files), root=root)


def _is_derived_path(relative: str) -> bool:
    """Return whether a snapshot-relative path belongs to a derived area."""
    parts = Path(relative).parts
    return relative in EXCLUDED or (
        len(parts) == 2
        and (
            (parts[0] == "conversations" and bool(CONVERSATION_LOG.fullmatch(parts[1])))
            or (
                parts[0] == "live"
                and bool(LIVE_READ.fullmatch(parts[1]) or LIVE_READ_TEMP.fullmatch(parts[1]))
            )
        )
    )


def _unexpected_files(snapshot_dir: Path, expected: set[str]) -> list[str]:
    unexpected: list[str] = []
    for path in Path(snapshot_dir).rglob("*"):
        relative = path.relative_to(snapshot_dir).as_posix()
        if path.is_symlink() and path.parts[len(Path(snapshot_dir).parts)] in _DERIVED_DIRECTORIES:
            unexpected.append(relative)
            continue
        if not path.is_file() or _is_os_metadata(path):
            continue
        if _is_derived_path(relative):
            continue
        if relative not in expected:
            unexpected.append(relative)
    return sorted(unexpected)


def verify_snapshot(
    snapshot_dir: Path,
    expected_root: str | None = None,
    *,
    require_signature: bool = False,
    expected_signer: str | None = None,
) -> VerificationReport:
    snapshot_dir = Path(snapshot_dir)
    try:
        recorded = _load_recorded(snapshot_dir)
    except HashesUnreadable as exc:
        message = f"hashes.json unreadable: {exc}"
        categories = {name: VerificationCategory(name, False, message) for name in CATEGORIES}
        return VerificationReport(root=None, categories=categories)
    categories: dict[str, VerificationCategory] = {}
    if recorded is None:
        for name in CATEGORIES:
            categories[name] = VerificationCategory(name, False, "missing hashes.json")
        return VerificationReport(root=None, categories=categories)

    actual = build_hashes(snapshot_dir)
    missing = sorted(set(recorded.files) - set(actual.files))
    changed = sorted(
        path
        for path, digest in recorded.files.items()
        if actual.files.get(path) not in (None, digest)
    )
    unexpected = sorted(
        set(_unexpected_files(snapshot_dir, set(recorded.files))) | set(_unsafe_names(snapshot_dir))
    )

    def cat(name: str, paths: list[str]) -> VerificationCategory:
        return VerificationCategory(name, not paths, ", ".join(paths))

    categories["manifest"] = cat("manifest", [p for p in missing + changed if p == "manifest.json"])
    categories["evidence"] = cat(
        "evidence", [p for p in missing + changed if p.startswith("evidence/")]
    )
    categories["raw"] = cat("raw", [p for p in missing + changed if p.startswith("raw/")])
    categories["unexpected files"] = cat("unexpected files", unexpected)
    ignored = _ignored_metadata(snapshot_dir)
    # Informational only: never fails, but a skipped file is always listed.
    categories["ignored metadata"] = VerificationCategory(
        "ignored metadata", True, ", ".join(ignored)
    )
    root_ok = recorded.root == actual.root and (
        expected_root is None or expected_root == recorded.root
    )
    categories["root match"] = VerificationCategory("root match", root_ok, recorded.root)
    signature = verify_signature(snapshot_dir, expected_signer=expected_signer)
    signature_ok = signature.ok and not (require_signature and signature.message == "not present")
    signature_message = (
        "missing signature"
        if require_signature and signature.message == "not present"
        else signature.message
    )
    if signature.ok and signature.signer:
        signature_message = (
            f"{signature_message} (signer {signature.primary_signer or signature.signer})"
        )
    categories["signature"] = VerificationCategory("signature", signature_ok, signature_message)
    return VerificationReport(
        root=recorded.root,
        categories=categories,
        signature_valid=bool(signature.ok and signature.signer),
    )
