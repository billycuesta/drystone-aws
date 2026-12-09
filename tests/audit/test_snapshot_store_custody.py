"""Sealing and publication failures must not compromise project snapshots."""

import json
from datetime import UTC, datetime

from drystone.ai.config import SigningConfig
from drystone.audit.integrity import verify_snapshot
from drystone.audit.signing import SignatureResult
from drystone.collect.base import CollectionContext
from drystone.project import snapshots


def _context():
    return CollectionContext(session=object(), account_id="123456789012", regions=("eu-west-1",))


def test_signing_config_signs_project_snapshot_hashes(tmp_path, monkeypatch):
    monkeypatch.setattr(
        snapshots, "load_signing_config", lambda: SigningConfig(method="gpg", key_id="ABCDEF")
    )
    seen = []

    def sign(directory, key_id):
        seen.append((directory, key_id))
        (directory / "hashes.json.sig").write_text("test signature")
        return SignatureResult(True, "signed")

    monkeypatch.setattr(snapshots, "sign_hashes", sign)
    result = snapshots.take_snapshot(tmp_path, _context(), collectors=())
    name = result.name
    output = tmp_path / "snapshots" / name

    assert result.signing.status == "signed"
    assert seen[0][1] == "ABCDEF"
    assert (seen[0][0] / "hashes.json").exists() is False  # staging was removed
    assert (output / "hashes.json.sig").read_text() == "test signature"
    assert json.loads((output / "hashes.json").read_text())["root"]


def test_signing_failure_keeps_verified_snapshot_and_logs_it(tmp_path, monkeypatch):
    monkeypatch.setattr(
        snapshots, "load_signing_config", lambda: SigningConfig(method="gpg", key_id="ABCDEF")
    )
    monkeypatch.setattr(
        snapshots, "sign_hashes", lambda *_: SignatureResult(False, "signer unavailable")
    )

    result = snapshots.take_snapshot(tmp_path, _context(), collectors=())
    name = result.name
    output = tmp_path / "snapshots" / name

    assert result.signing.status == "failed"
    assert result.signing.message == "signer unavailable"
    assert verify_snapshot(output).ok
    assert any(
        entry.type == "snapshot_collected" and entry.snapshot == name
        for entry in snapshots.read_logbook(tmp_path).entries
    )


def test_broken_signing_config_keeps_verified_snapshot_and_logs_it(tmp_path, monkeypatch):
    def broken_config():
        raise ValueError("invalid signing configuration")

    monkeypatch.setattr(snapshots, "load_signing_config", broken_config)
    result = snapshots.take_snapshot(tmp_path, _context(), collectors=())
    output = tmp_path / "snapshots" / result.name

    assert result.signing.status == "failed"
    assert result.signing.message == "invalid signing configuration"
    assert not (output / "hashes.json.sig").exists()
    assert verify_snapshot(output).ok
    assert any(
        entry.type == "snapshot_collected" and entry.snapshot == result.name
        for entry in snapshots.read_logbook(tmp_path).entries
    )


def test_repeated_snapshot_does_not_overwrite_existing_sealed_snapshot(tmp_path, monkeypatch):
    instant = datetime(2026, 1, 1, tzinfo=UTC)

    class FrozenDatetime:
        @staticmethod
        def now(_timezone):
            return instant

    monkeypatch.setattr(snapshots, "datetime", FrozenDatetime)
    first, _ = snapshots.take_snapshot(tmp_path, _context(), collectors=())
    original = tmp_path / "snapshots" / first
    root = verify_snapshot(original).root

    second, _ = snapshots.take_snapshot(tmp_path, _context(), collectors=())

    assert first != second
    assert second.startswith(first + "-")
    assert verify_snapshot(original).ok
    assert verify_snapshot(original).root == root
    assert verify_snapshot(tmp_path / "snapshots" / second).ok
