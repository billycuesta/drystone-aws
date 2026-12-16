from datetime import UTC, datetime, timedelta

import pytest

from drystone.audit.integrity import write_hashes
from drystone.core.evidence import EvidenceSnapshot, SnapshotManifest, save_snapshot
from drystone.logbook.store import append, read_logbook
from drystone.project.transfer import (
    TransferError,
    export,
    import_snapshot,
    require_symmetric_decryption,
)


class FakeCipher:
    def encrypt(self, source, destination):
        destination.write_bytes(source.read())

    def decrypt(self, source, destination):
        destination.write(source.read_bytes())


def capture(project, name, kind, when, **parameters):
    folder = project / "snapshots" / name
    folder.mkdir(parents=True)
    save_snapshot(
        EvidenceSnapshot(
            manifest=SnapshotManifest(
                account_id="123456789012",
                partition="aws",
                regions=("us-east-1",),
                started_at=when,
                finished_at=when,
                drystone_version="test",
                parameters={"kind": kind, **parameters},
            ),
            entries=(),
        ),
        folder,
    )
    append(
        project,
        {
            "type": "snapshot_collected",
            "snapshot": name,
            "kind": kind,
            "parent": parameters.get("parent"),
            "inventory_snapshot": parameters.get("inventory_snapshot"),
            "regions": ["us-east-1"],
            "root_hash": write_hashes(folder).root,
        },
    )


SYMMETRIC = "\n".join(
    [
        "[GNUPG:] NEED_PASSPHRASE_SYM 9 3 2",
        "[GNUPG:] BEGIN_DECRYPTION",
        "[GNUPG:] DECRYPTION_INFO 2 9 0",
        "[GNUPG:] PLAINTEXT 62 0",
        "[GNUPG:] DECRYPTION_OKAY",
        "[GNUPG:] GOODMDC",
        "[GNUPG:] END_DECRYPTION",
    ]
)


def test_symmetric_integrity_protected_decryption_is_accepted():
    require_symmetric_decryption(SYMMETRIC)


@pytest.mark.parametrize(
    "status",
    [
        "[GNUPG:] PLAINTEXT 62 0\n[GNUPG:] PLAINTEXT_LENGTH 10",
        "[GNUPG:] ENC_TO 0123456789ABCDEF 1 0\n" + SYMMETRIC,
        SYMMETRIC.replace("DECRYPTION_OKAY", "DECRYPTION_FAILED"),
        "",
    ],
    ids=["literal-only", "public-key", "failed", "no-status"],
)
def test_files_that_skip_the_passphrase_are_refused(status):
    with pytest.raises(TransferError) as raised:
        require_symmetric_decryption(status)
    assert raised.value.key == "transfer.not_passphrase_encrypted"


@pytest.mark.parametrize("language", ["en", "es"])
def test_future_capture_time_cannot_pin_the_current_snapshot(tmp_path, language):
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    future = datetime.now(UTC) + timedelta(days=365)
    capture(source, "inventory", "inventory", future)
    capture(source, "full", "full", future, inventory_snapshot="inventory")
    file = export(source, destination=tmp_path / "x.tar.gpg", cipher=FakeCipher())
    before = read_logbook(target).entries
    with pytest.raises(TransferError) as raised:
        import_snapshot(
            file, target, account_id="123456789012", partition="aws", cipher=FakeCipher()
        )
    assert raised.value.key == "transfer.capture_time_invalid"
    assert read_logbook(target).entries == before
    assert not (target / "snapshots").exists() or not any((target / "snapshots").iterdir())
    from drystone.mcp.i18n import engine_text

    text = engine_text("transfer.capture_time_invalid", language)
    assert ("futuro" in text) if language == "es" else ("future" in text)
