import io
import tarfile
from datetime import UTC, datetime

import pytest

from drystone.audit.integrity import write_hashes
from drystone.core.evidence import EvidenceSnapshot, SnapshotManifest, save_snapshot
from drystone.logbook.store import append, read_logbook
from drystone.project.snapshots import current_snapshot
from drystone.project.transfer import export, import_snapshot


class FakeCipher:
    def encrypt(self, source, destination):
        destination.write_bytes(source.read())

    def decrypt(self, source, destination):
        destination.write(source.read_bytes())


def capture(project, name, kind, **parameters):
    folder = project / "snapshots" / name
    folder.mkdir(parents=True)
    now = datetime.now(UTC)
    snapshot = EvidenceSnapshot(
        manifest=SnapshotManifest(
            account_id="123456789012",
            partition="aws",
            regions=("us-east-1",),
            started_at=now,
            finished_at=now,
            drystone_version="test",
            parameters={"kind": kind, **parameters},
        ),
        entries=(),
    )
    save_snapshot(snapshot, folder)
    hashes = write_hashes(folder)
    append(
        project,
        {
            "type": "snapshot_collected",
            "snapshot": name,
            "kind": kind,
            "parent": parameters.get("parent"),
            "inventory_snapshot": parameters.get("inventory_snapshot"),
            "regions": ["us-east-1"],
            "root_hash": hashes.root,
        },
    )


def test_transfer_family_round_trip_and_duplicate(tmp_path):
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    for name, kind, params in (
        ("inventory", "inventory", {}),
        ("full", "full", {"inventory_snapshot": "inventory"}),
        ("retry", "complement", {"parent": "full"}),
    ):
        capture(source, name, kind, **params)
    file = tmp_path / "export.gpg"
    export(source, destination=file, cipher=FakeCipher())
    result = import_snapshot(
        file, target, cipher=FakeCipher(), account_id="123456789012", partition="aws"
    )
    assert result.imported == ("inventory", "full", "retry")
    assert current_snapshot(source) == current_snapshot(target)
    assert [
        (e.kind, e.snapshot, e.imported_at is not None, e.captured_at is not None)
        for e in read_logbook(target).entries
    ] == [
        ("inventory", "inventory", True, True),
        ("full", "full", True, True),
        ("complement", "retry", True, True),
    ]
    assert (
        import_snapshot(
            file, target, cipher=FakeCipher(), account_id="123456789012", partition="aws"
        ).skipped
        == result.imported
    )


def test_mismatch_and_integrity_leave_target_unchanged(tmp_path):
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    capture(source, "full", "full")
    file = tmp_path / "export.gpg"
    export(source, destination=file, cipher=FakeCipher())
    with pytest.raises(ValueError, match="account|partition"):
        import_snapshot(
            file, target, cipher=FakeCipher(), account_id="999999999999", partition="aws"
        )
    assert list(target.iterdir()) == []
    data = file.read_bytes().replace(b'"drystone_version": "test"', b'"drystone_version": "oops"')
    file.write_bytes(data)
    with pytest.raises(ValueError, match="integrity|identity"):
        import_snapshot(
            file, target, cipher=FakeCipher(), account_id="123456789012", partition="aws"
        )
    assert list(target.iterdir()) == []


@pytest.mark.parametrize(
    "member", ["../escape", "/absolute", "snapshots/full/link", "outside/file"]
)
def test_unsafe_archive_rejected(tmp_path, member):
    target = tmp_path / "target"
    target.mkdir()
    file = tmp_path / "bad.gpg"
    with tarfile.open(file, "w") as archive:
        info = tarfile.TarInfo(member)
        info.size = 0
        if member.endswith("link"):
            info.type = tarfile.SYMTYPE
            info.linkname = "/tmp"
        archive.addfile(info, io.BytesIO())
    with pytest.raises(ValueError):
        import_snapshot(
            file, target, cipher=FakeCipher(), account_id="123456789012", partition="aws"
        )
    assert list(target.iterdir()) == []
