"""Adversarial tamper tests for snapshot integrity verification."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from drystone.audit.integrity import verify_snapshot
from tests.audit.test_collect_raw_layout import _collect


def _snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return _collect(tmp_path, monkeypatch)


def _assert_tamper_fails(path: Path, *, expected_root: str | None = None) -> None:
    report = verify_snapshot(path, expected_root=expected_root, require_signature=True)
    assert not report.ok


def _flip_one_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    assert data
    data[len(data) // 2] ^= 0x01
    path.write_bytes(bytes(data))


@pytest.mark.parametrize(
    "relative", ["manifest.json", "evidence/iam/account_aliases/global.json", "raw/index.json"]
)
def test_single_byte_flip_in_manifest_evidence_or_raw_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    target = snap / relative
    if not target.exists():
        target = next((snap / "raw").rglob("*.json.gz"))

    _flip_one_byte(target)

    _assert_tamper_fails(snap)


@pytest.mark.parametrize("mutation", ["truncate", "delete", "rename"])
def test_truncate_delete_or_rename_covered_files_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    target = snap / "manifest.json"
    if mutation == "truncate":
        target.write_text(target.read_text()[:10], encoding="utf-8")
    elif mutation == "delete":
        target.unlink()
    else:
        target.rename(snap / "manifest.json.bak")

    _assert_tamper_fails(snap)


@pytest.mark.parametrize("directory", [".", "evidence", "raw"])
def test_added_file_in_snapshot_directories_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory: str
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    (snap / directory / "evil.json").write_text("{}", encoding="utf-8")

    _assert_tamper_fails(snap)


def test_empty_covered_directory_after_deleting_file_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    for path in (snap / "evidence").rglob("*.json"):
        path.unlink()

    _assert_tamper_fails(snap)


@pytest.mark.parametrize("target", ["outside", "inside"])
def test_symlink_inside_raw_is_unexpected_or_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    link = snap / "raw" / "link.json"
    link_target = tmp_path / "outside.txt" if target == "outside" else snap / "manifest.json"
    link_target.write_text("outside", encoding="utf-8") if target == "outside" else None
    link.symlink_to(link_target)

    _assert_tamper_fails(snap)


@pytest.mark.parametrize(
    "record",
    [
        {"algorithm": "sha256", "files": {"../x": "0" * 64}, "root": "0" * 64},
        {"algorithm": "sha256", "files": {"/tmp/x": "0" * 64}, "root": "0" * 64},
        {"algorithm": "sha256", "files": {"evidence/../manifest.json": "0" * 64}, "root": "0" * 64},
        {"algorithm": "sha512", "files": {}, "root": "0" * 64},
        {"algorithm": "sha256", "files": [], "root": "0" * 64},
        {"algorithm": "sha256", "files": {"manifest.json": "0" * 10_000}, "root": "0" * 64},
    ],
)
def test_malicious_hashes_json_shapes_fail_without_raising(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, record: dict[str, object]
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    (snap / "hashes.json").write_text(json.dumps(record), encoding="utf-8")

    _assert_tamper_fails(snap)


def test_hashes_json_duplicate_keys_fail_without_raising(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    (snap / "hashes.json").write_text(
        '{"algorithm":"sha256","files":{"manifest.json":"' + "0" * 64 + '",'
        '"manifest.json":"' + "1" * 64 + '"},"root":"' + "0" * 64 + '"}',
        encoding="utf-8",
    )

    _assert_tamper_fails(snap)


def test_root_mismatch_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    snap = _snapshot(tmp_path, monkeypatch)

    _assert_tamper_fails(snap, expected_root="0" * 64)


def test_signature_file_with_missing_gpg_fails_without_raising(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    (snap / "hashes.json.sig").write_text("signature", encoding="utf-8")

    def missing_gpg(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("gpg")

    monkeypatch.setattr(subprocess, "run", missing_gpg)

    _assert_tamper_fails(snap)


def test_case_insensitive_alias_directory_is_unexpected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    try:
        shutil.copytree(snap / "evidence", snap / "Evidence")
    except FileExistsError:
        pytest.skip(
            "case-insensitive filesystems alias Evidence/ to evidence/: same directory, no bypass"
        )

    _assert_tamper_fails(snap)


def test_documented_os_metadata_is_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    snap = _snapshot(tmp_path, monkeypatch)
    (snap / ".DS_Store").write_text("finder", encoding="utf-8")

    report = verify_snapshot(snap)

    assert report.ok
    assert ".DS_Store" in report.categories["ignored metadata"].message
