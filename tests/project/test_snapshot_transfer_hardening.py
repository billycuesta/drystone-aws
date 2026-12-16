"""Adversarial archive bounds and terminal export options (fake cipher only)."""

import gzip
import io
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from drystone.cli.main import main
from drystone.project import transfer
from drystone.project.store import create_project
from drystone.project.transfer import GpgCipher, TransferError, export, import_snapshot
from tests.project.test_project_store import make_project
from tests.project.test_snapshot_transfer import FakeCipher, capture
from tests.project.test_snapshot_transfer_return import sealed


@pytest.mark.parametrize(
    "name,kind",
    [
        ("/absolute", "file"),
        ("snapshots/../../escape", "file"),
        ("snapshots/full/escape", "symlink"),
        ("snapshots/full/escape", "hardlink"),
        ("snapshots/full/escape", "fifo"),
        ("snapshots/full/escape", "character"),
        ("outside/snapshot", "file"),
        ("snapshots/full/unexpected.json", "file"),
    ],
)
def test_unsafe_archive_rejected_without_project_or_temp_files(tmp_path, monkeypatch, name, kind):
    target = tmp_path / "target"
    target.mkdir()
    archive_path = tmp_path / "malicious.gpg"
    with tarfile.open(archive_path, "w") as archive:
        entry = tarfile.TarInfo(name)
        entry.type = {
            "file": tarfile.REGTYPE,
            "symlink": tarfile.SYMTYPE,
            "hardlink": tarfile.LNKTYPE,
            "fifo": tarfile.FIFOTYPE,
            "character": tarfile.CHRTYPE,
        }[kind]
        if kind in {"symlink", "hardlink"}:
            entry.linkname = "../../outside"
        archive.addfile(entry, io.BytesIO())
    temporary_folders = []
    original = transfer.tempfile.TemporaryDirectory

    def tracked(*args, **kwargs):
        temporary = original(*args, **kwargs)
        temporary_folders.append(Path(temporary.name))
        return temporary

    monkeypatch.setattr(transfer.tempfile, "TemporaryDirectory", tracked)
    with pytest.raises(ValueError):
        import_snapshot(
            archive_path, target, account_id="123456789012", partition="aws", cipher=FakeCipher()
        )
    assert list(target.iterdir()) == []
    assert temporary_folders and all(not folder.exists() for folder in temporary_folders)
    assert not (tmp_path / "escape").exists()


def test_unpacked_size_limit_rejects_sparse_bomb_without_extraction(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    assert transfer.MAX_BYTES == 1_000_000_000
    target = tmp_path / "target"
    target.mkdir()
    archive_path = tmp_path / "large.gpg"
    with archive_path.open("wb") as stream:
        header = tarfile.TarInfo("snapshots/full/raw/large.bin")
        header.size = transfer.MAX_BYTES + 1
        # A sparse archive: allocate no actual 1 GB of client data on disk.
        stream.write(header.tobuf())
        stream.seek(512 + ((header.size + 511) // 512) * 512)
        stream.write(b"\0" * 1024)
    with pytest.raises(TransferError, match="limit"):
        import_snapshot(
            archive_path, target, account_id="123456789012", partition="aws", cipher=FakeCipher()
        )
    assert list(target.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))


def test_file_count_limit_rejects_archive_without_extraction(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    assert transfer.MAX_FILES == 50_000
    target = tmp_path / "target"
    target.mkdir()
    archive_path = tmp_path / "many.gpg"
    with tarfile.open(archive_path, "w") as archive:
        descriptor = tarfile.TarInfo("descriptor.json")
        archive.addfile(descriptor, io.BytesIO())
        for index in range(transfer.MAX_FILES):
            info = tarfile.TarInfo(f"snapshots/full/evidence/{index}.json")
            archive.addfile(info, io.BytesIO())
    with pytest.raises(TransferError, match="limit"):
        import_snapshot(
            archive_path, target, account_id="123456789012", partition="aws", cipher=FakeCipher()
        )
    assert list(target.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))


def test_decrypted_stream_is_bounded_before_writing_archive(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(transfer, "MAX_BYTES", 4096)
    monkeypatch.setattr(transfer, "MAX_TAR_OVERHEAD", 1024, raising=False)
    target = tmp_path / "target"
    target.mkdir()
    encrypted = tmp_path / "expansion.gpg"
    encrypted.write_bytes(b"compressed input")

    class ExpandingCipher:
        def decrypt(self, source, destination):
            assert source == encrypted
            for _ in range(8):
                destination.write(b"A" * 1024)

    with pytest.raises(TransferError, match="limit"):
        import_snapshot(
            encrypted,
            target,
            account_id="123456789012",
            partition="aws",
            cipher=ExpandingCipher(),
        )
    assert list(target.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))


def test_gpg_process_is_killed_when_decrypted_stream_exceeds_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(transfer, "MAX_BYTES", 4096)
    monkeypatch.setattr(transfer, "MAX_TAR_OVERHEAD", 1024)
    target = tmp_path / "target"
    target.mkdir()
    encrypted = tmp_path / "bomb.gpg"
    encrypted.write_bytes(b"compressed input")
    processes = []

    class Process:
        def __init__(self):
            self.stdout = io.BytesIO(b"A" * 8192)
            self.killed = False

        def poll(self):
            return None

        def kill(self):
            self.killed = True

        def wait(self):
            return 0

    def fake_popen(args, **kwargs):
        assert args[:2] == ["gpg", "--no-options"]
        assert kwargs["stdout"] == transfer.subprocess.PIPE
        process = Process()
        processes.append(process)
        return process

    monkeypatch.setattr(transfer.subprocess, "Popen", fake_popen)
    with pytest.raises(TransferError, match="limit"):
        import_snapshot(
            encrypted,
            target,
            account_id="123456789012",
            partition="aws",
            cipher=GpgCipher(),
        )
    assert len(processes) == 1 and processes[0].killed
    assert list(target.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))


def test_gzip_tar_is_refused_even_when_inner_snapshot_is_valid(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    capture(source, "finished", "full")
    plain = tmp_path / "plain.gpg"
    export(source, destination=plain, cipher=FakeCipher())
    compressed = tmp_path / "gzip.gpg"
    compressed.write_bytes(gzip.compress(plain.read_bytes()))
    with pytest.raises(TransferError, match="archive|format"):
        import_snapshot(
            compressed,
            target,
            account_id="123456789012",
            partition="aws",
            cipher=FakeCipher(),
        )
    assert list(target.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))


def test_directory_flood_cannot_bypass_archive_entry_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(transfer, "MAX_FILES", 3)
    target = tmp_path / "target"
    target.mkdir()
    archive_path = tmp_path / "directories.gpg"
    with tarfile.open(archive_path, "w") as archive:
        for index in range(4):
            info = tarfile.TarInfo(f"snapshots/full/evidence/directory-{index}")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
    with pytest.raises(TransferError, match="limit"):
        import_snapshot(
            archive_path,
            target,
            account_id="123456789012",
            partition="aws",
            cipher=FakeCipher(),
        )
    assert list(target.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))


def test_cli_snapshot_selects_older_family_with_inventory_and_retries(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(transfer, "GpgCipher", FakeCipher)
    root = tmp_path / "drystone" / "projects"
    source = create_project(make_project("source"), base=root)
    target = create_project(make_project("target"), base=root)
    capture(source, "inventory", "inventory")
    capture(source, "older", "full", inventory_snapshot="inventory")
    capture(source, "retry", "complement", parent="older")
    capture(source, "latest", "full")
    archive_path = tmp_path / "selected.gpg"
    output, errors = io.StringIO(), io.StringIO()
    assert (
        main(
            ["snapshot", "export", "source", "--snapshot", "older", "--output", str(archive_path)],
            out=output,
            err=errors,
        )
        == 0
    )
    assert archive_path.exists() and archive_path.stat().st_mode & 0o777 == 0o600
    assert str(archive_path) in output.getvalue()
    output, errors = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(archive_path), "target"], out=output, err=errors) == 0
    assert "inventory, older, retry" in output.getvalue()
    assert {path.name for path in (target / "snapshots").iterdir()} == {
        "inventory",
        "older",
        "retry",
    }
    before = (target / "logbook.jsonl").read_bytes()
    output, errors = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(archive_path), "target"], out=output, err=errors) == 0
    assert "already present: inventory, older, retry" in output.getvalue()
    assert (target / "logbook.jsonl").read_bytes() == before


def test_in_progress_full_cannot_be_exported(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    capture(project, "finished", "full")
    staging = project / "snapshots" / "unfinished"
    staging.mkdir()
    (staging / "manifest.json").write_text("{}")
    destination = tmp_path / "refused.gpg"
    with pytest.raises(TransferError, match="finished"):
        export(project, snapshot="unfinished", destination=destination, cipher=FakeCipher())
    assert not destination.exists()
    assert not any(tmp_path.glob(".snapshot-export-*"))


@pytest.mark.parametrize("operation", ["export", "import"])
def test_missing_gpg_refuses_without_plaintext_or_leftovers(tmp_path, monkeypatch, operation):
    monkeypatch.setattr(transfer.tempfile, "tempdir", str(tmp_path))
    project = tmp_path / "project"
    project.mkdir()
    capture(project, "finished", "full")

    def missing(*_args, **_kwargs):
        raise FileNotFoundError("gpg")

    monkeypatch.setattr(transfer.subprocess, "run", missing)
    monkeypatch.setattr(transfer.subprocess, "Popen", missing)
    output = tmp_path / "no-export.gpg"
    if operation == "export":
        with pytest.raises(TransferError, match="gpg is not installed"):
            export(project, destination=output, cipher=GpgCipher())
        assert not output.exists()
        assert not any(tmp_path.glob(".snapshot-export-*"))
    else:
        encrypted = tmp_path / "source.gpg"
        export(project, destination=encrypted, cipher=FakeCipher())
        target = tmp_path / "target"
        target.mkdir()
        with pytest.raises(TransferError, match="gpg is not installed"):
            import_snapshot(
                encrypted, target, account_id="123456789012", partition="aws", cipher=GpgCipher()
            )
        assert list(target.iterdir()) == []
    assert not any(tmp_path.glob("drystone-import-*"))


def test_export_missing_or_older_snapshot_is_refused_without_output(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    sealed(source, "full", datetime.now(UTC) - timedelta(hours=1))
    target = tmp_path / "missing.gpg"
    with pytest.raises(TransferError, match="finished"):
        export(source, snapshot="not-a-full", destination=target, cipher=FakeCipher())
    assert not target.exists()
