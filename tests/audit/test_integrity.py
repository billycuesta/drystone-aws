import json
from datetime import UTC, datetime

import pytest

from drystone.audit.integrity import build_hashes, verify_snapshot, write_hashes
from drystone.audit.signing import SignatureResult
from drystone.core.evidence import (
    CollectionStatus,
    EvidenceEntry,
    EvidenceSnapshot,
    SnapshotManifest,
    save_snapshot,
)

NOW = datetime(2026, 10, 8, 12, tzinfo=UTC)


def make_snapshot():
    return EvidenceSnapshot(
        manifest=SnapshotManifest(
            account_id="123456789012",
            partition="aws",
            regions=("eu-west-1",),
            started_at=NOW,
            finished_at=NOW,
            drystone_version="0.0.0",
            collected_by="arn:aws:iam::123456789012:user/auditor",
            profile="audit",
            parameters={"regions": ["eu-west-1"], "output": "snap"},
        ),
        entries=(
            EvidenceEntry(
                key="iam/account_summary",
                region="global",
                status=CollectionStatus.collected,
                data={"Users": 1},
                api_calls=("iam:GetAccountSummary",),
                collected_at=NOW,
            ),
        ),
    )


def test_results_json_added_after_hashing_is_unexpected(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "index.json").write_text("[]\n", encoding="utf-8")
    hashes = write_hashes(tmp_path)
    before = hashes.root
    (tmp_path / "results.json").write_text('{"changed": true}\n', encoding="utf-8")

    report = verify_snapshot(tmp_path)

    assert not report.ok
    assert not report.categories["unexpected files"].ok
    assert report.categories["unexpected files"].message == "results.json"
    assert build_hashes(tmp_path).root == before
    assert "manifest.json" in hashes.files
    assert "evidence/iam/account_summary/global.json" in hashes.files
    assert "raw/index.json" in hashes.files
    assert "results.json" not in hashes.files


def test_conversations_are_derived_and_excluded_from_hashes_and_unexpected_files(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    conversations = tmp_path / "conversations"
    conversations.mkdir()
    conversation = conversations / "2026-10-08T12-00-00Z-iam-test.jsonl"
    conversation.write_text('{"turn":1}\\n', encoding="utf-8")

    hashes = write_hashes(tmp_path)
    assert all(not name.startswith("conversations/") for name in hashes.files)
    assert verify_snapshot(tmp_path).ok

    conversation.write_text('{"turn":1,"shown":"edited"}\\n', encoding="utf-8")
    assert verify_snapshot(tmp_path).ok
    assert build_hashes(tmp_path).root == hashes.root


def test_report_html_added_after_hashing_is_unexpected(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "index.json").write_text("[]\n", encoding="utf-8")
    hashes = write_hashes(tmp_path)
    before = hashes.root

    (tmp_path / "report.html").write_text("<!doctype html>\n", encoding="utf-8")

    report = verify_snapshot(tmp_path)

    assert not report.ok
    assert not report.categories["unexpected files"].ok
    assert report.categories["unexpected files"].message == "report.html"
    assert build_hashes(tmp_path).root == before
    assert "report.html" not in hashes.files


def test_verify_detects_tamper_delete_unexpected_and_root_mismatch(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    write_hashes(tmp_path)
    assert verify_snapshot(tmp_path).ok

    (tmp_path / "manifest.json").write_text('{"tampered":true}\n', encoding="utf-8")
    report = verify_snapshot(tmp_path, expected_root="not-the-root")

    assert not report.ok
    assert not report.categories["manifest"].ok
    assert not report.categories["root match"].ok


def test_verify_detects_deleted_and_unexpected_files(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    write_hashes(tmp_path)
    (tmp_path / "evidence" / "iam" / "account_summary" / "global.json").unlink()
    (tmp_path / "extra.txt").write_text("unexpected\n", encoding="utf-8")

    report = verify_snapshot(tmp_path)

    assert not report.ok
    assert not report.categories["evidence"].ok
    assert not report.categories["unexpected files"].ok


def test_verify_reports_unreadable_hashes_json_for_invalid_shapes(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    cases = [
        "{not json",
        json.dumps({"algorithm": "sha256", "root": "abc"}),
        json.dumps({"algorithm": "sha256", "files": [], "root": 123}),
    ]
    for payload in cases:
        (tmp_path / "hashes.json").write_text(payload, encoding="utf-8")
        report = verify_snapshot(tmp_path)
        assert not report.ok
        assert all(not category.ok for category in report.categories.values())
        assert all(
            category.message.startswith("hashes.json unreadable:")
            for category in report.categories.values()
        )


@pytest.mark.parametrize(
    ("signature", "expected"),
    [
        (SignatureResult(True, "different wording", signer="A" * 40), True),
        (SignatureResult(True, "not present"), False),
        (SignatureResult(False, "invalid", signer="A" * 40), False),
        (SignatureResult(True, "different wording"), False),
    ],
)
def test_signature_valid_requires_verified_signer(tmp_path, monkeypatch, signature, expected):
    save_snapshot(make_snapshot(), tmp_path)
    write_hashes(tmp_path)
    monkeypatch.setattr(
        "drystone.audit.integrity.verify_signature", lambda *args, **kwargs: signature
    )

    assert verify_snapshot(tmp_path).signature_valid is expected


@pytest.mark.parametrize("hashes", [None, "{not json"])
def test_signature_valid_false_without_readable_hashes(tmp_path, hashes):
    if hashes is not None:
        (tmp_path / "hashes.json").write_text(hashes, encoding="utf-8")

    assert verify_snapshot(tmp_path).signature_valid is False


def test_manifest_new_fields_default_for_old_snapshots(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    for key in (
        "collected_by",
        "profile",
        "schema_version",
        "host",
        "drystone_commit",
        "parameters",
    ):
        manifest.pop(key, None)
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    loaded = SnapshotManifest.model_validate_json((tmp_path / "manifest.json").read_text())

    assert loaded.schema_version == 1
    assert loaded.host is None
    assert loaded.collected_by is None
    assert loaded.parameters == {}


def test_file_manager_metadata_is_neither_hashed_nor_reported_as_unexpected(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    (tmp_path / "evidence" / "junk").write_bytes(b"companion")
    write_hashes(tmp_path)
    recorded = json.loads((tmp_path / "hashes.json").read_text())

    for relative in (".DS_Store", "evidence/.DS_Store", "raw/Thumbs.db", "evidence/._junk"):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes.fromhex("00051607") + b"finder noise")

    report = verify_snapshot(tmp_path)

    assert report.ok
    assert build_hashes(tmp_path).root == recorded["root"]
    assert not [name for name in recorded["files"] if name.endswith((".DS_Store", "Thumbs.db"))]


def test_ignored_metadata_is_listed_and_forged_appledouble_names_are_not_skipped(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    (tmp_path / "raw").mkdir(exist_ok=True)
    (tmp_path / "raw" / "real").write_bytes(b"companion")
    write_hashes(tmp_path)
    (tmp_path / "evidence" / ".DS_Store").write_bytes(b"finder noise")
    (tmp_path / "raw" / "._real").write_bytes(bytes.fromhex("00051607") + b"apple")
    (tmp_path / "raw" / "._forged").write_bytes(b'{"not": "appledouble"}')

    report = verify_snapshot(tmp_path)

    assert not report.categories["unexpected files"].ok
    assert report.categories["unexpected files"].message == "raw/._forged"
    ignored = report.categories["ignored metadata"]
    assert ignored.ok
    assert "evidence/.DS_Store" in ignored.message
    assert "raw/._real" in ignored.message
    assert "._forged" not in ignored.message


def test_appledouble_without_a_companion_file_is_not_skipped(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    write_hashes(tmp_path)
    (tmp_path / "raw").mkdir(exist_ok=True)
    (tmp_path / "raw" / "._orphan").write_bytes(bytes.fromhex("00051607") + b"hidden payload")

    report = verify_snapshot(tmp_path)

    assert not report.ok
    assert report.categories["unexpected files"].message == "raw/._orphan"


def _conversations(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    directory = tmp_path / "conversations"
    directory.mkdir()
    (directory / "2026-10-08T12-00-00.000000Z-iam.jsonl").write_text("{}\n", encoding="utf-8")
    return directory


def test_conversations_perimeter_covers_only_session_logs(tmp_path):
    directory = _conversations(tmp_path)
    write_hashes(tmp_path)
    assert verify_snapshot(tmp_path).ok

    (directory / "payload.bin").write_bytes(b"not a conversation")
    report = verify_snapshot(tmp_path)
    assert not report.ok
    assert "conversations/payload.bin" in report.categories["unexpected files"].message


def test_conversations_perimeter_rejects_nested_files(tmp_path):
    directory = _conversations(tmp_path)
    write_hashes(tmp_path)
    (directory / "nested").mkdir()
    (directory / "nested" / "session.jsonl").write_text("{}\n", encoding="utf-8")
    assert not verify_snapshot(tmp_path).ok


def test_conversations_perimeter_rejects_symlinked_logs_and_directory(tmp_path):
    directory = _conversations(tmp_path)
    write_hashes(tmp_path)
    (directory / "link.jsonl").symlink_to(tmp_path / "manifest.json")
    assert not verify_snapshot(tmp_path).ok

    (directory / "link.jsonl").unlink()
    moved = tmp_path / "elsewhere"
    directory.rename(moved)
    (tmp_path / "conversations").symlink_to(moved, target_is_directory=True)
    assert not verify_snapshot(tmp_path).ok


def test_conversation_names_with_control_characters_fail_verification(tmp_path):
    directory = _conversations(tmp_path)
    write_hashes(tmp_path)
    (directory / "\x1b]0;pwned\x07.jsonl").write_text("{}\n", encoding="utf-8")
    assert not verify_snapshot(tmp_path).ok


def _live_read(tmp_path):
    save_snapshot(make_snapshot(), tmp_path)
    directory = tmp_path / "live"
    directory.mkdir()
    name = "read-20261105T150000123456Z-0123456789abcdef.json"
    (directory / name).write_text("{}", encoding="utf-8")
    return directory, name


def test_live_reads_are_derived_and_do_not_invalidate_the_snapshot(tmp_path):
    directory, name = _live_read(tmp_path)
    hashes = write_hashes(tmp_path)
    assert all(not file.startswith("live/") for file in hashes.files)
    assert verify_snapshot(tmp_path).ok

    (directory / name).write_text('{"edited": true}', encoding="utf-8")
    assert verify_snapshot(tmp_path).ok
    assert build_hashes(tmp_path).root == hashes.root


def test_live_perimeter_covers_only_read_artifacts(tmp_path):
    directory, _ = _live_read(tmp_path)
    write_hashes(tmp_path)

    (directory / "payload.bin").write_bytes(b"not a live read")
    report = verify_snapshot(tmp_path)
    assert not report.ok
    assert "live/payload.bin" in report.categories["unexpected files"].message


def test_interrupted_live_read_atomic_temp_is_tolerated_only_in_live(tmp_path):
    directory, name = _live_read(tmp_path)
    write_hashes(tmp_path)

    temp = f".{name}.4242.0123456789ab.tmp"
    (directory / temp).write_text("{}", encoding="utf-8")
    assert verify_snapshot(tmp_path).ok

    for other in (
        directory / ".other.json.4242.0123456789ab.tmp",
        directory / f".{name}.4242.0123456789ab.tmp.bak",
        directory / f"{name}.4242.0123456789ab.tmp",
        tmp_path / f".{name}.4242.0123456789ab.tmp",
    ):
        other.write_text("{}", encoding="utf-8")
        report = verify_snapshot(tmp_path)
        assert not report.ok, other
        other.unlink()


def test_live_perimeter_rejects_nested_files_and_symlinks(tmp_path):
    directory, _ = _live_read(tmp_path)
    write_hashes(tmp_path)
    (directory / "nested").mkdir()
    (directory / "nested" / "read-20261105T150000123456Z-0123456789abcdef.json").write_text("{}")
    assert not verify_snapshot(tmp_path).ok

    (directory / "nested" / "read-20261105T150000123456Z-0123456789abcdef.json").unlink()
    (directory / "nested").rmdir()
    (directory / "read-20261105T150000123456Z-fedcba9876543210.json").symlink_to(
        tmp_path / "manifest.json"
    )
    assert not verify_snapshot(tmp_path).ok
