"""Opt-in real-gpg snapshot round trip; never runs in the default suite."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from drystone.cli.main import main
from drystone.project import transfer
from drystone.project.snapshots import current_snapshot
from drystone.project.store import create_project, load_project
from drystone.project.transfer import GpgCipher, TransferError
from tests.project.test_project_store import make_project
from tests.project.test_snapshot_transfer_return import sealed

GPG = shutil.which("gpg")
pytestmark = pytest.mark.skipif(
    os.environ.get("DRYSTONE_REAL_GPG") != "1" or GPG is None,
    reason="opt in with DRYSTONE_REAL_GPG=1 and install gpg",
)


class LoopbackCipher(GpgCipher):
    """Only this opt-in test supplies a passphrase over an inherited FD."""

    @staticmethod
    def _loopback(args, *, source=None, destination=None):
        assert GPG is not None
        read_fd, write_fd = os.pipe()
        try:
            process = subprocess.Popen(
                [
                    GPG,
                    "--no-options",
                    "--batch",
                    "--yes",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    str(read_fd),
                    *args,
                ],
                stdin=source,
                stdout=subprocess.PIPE if destination is not None else subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                pass_fds=(read_fd,),
            )
        finally:
            os.close(read_fd)
        try:
            os.write(write_fd, b"synthetic-only-test-passphrase\n")
        finally:
            os.close(write_fd)
        try:
            if destination is not None:
                assert process.stdout is not None
                for chunk in iter(lambda: process.stdout.read(1024 * 1024), b""):
                    destination.write(chunk)
            if process.wait() != 0:
                assert process.stderr is not None
                raise RuntimeError(process.stderr.read().decode(errors="replace"))
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise
        finally:
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()

    def encrypt(self, source, destination):
        self._loopback(
            ["--symmetric", "--cipher-algo", "AES256", "--output", str(destination)],
            source=source,
        )

    def decrypt(self, source, destination):
        self._loopback(["--decrypt", str(source)], destination=destination)


def test_real_gpg_refuses_a_plaintext_literal_packet(tmp_path: Path, monkeypatch):
    home = Path(tempfile.mkdtemp(dir="/tmp", prefix="dgpg"))
    home.chmod(0o700)
    monkeypatch.setenv("GNUPGHOME", str(home))
    try:
        payload = tmp_path / "payload.tar"
        payload.write_bytes(b"not encrypted")
        literal = tmp_path / "literal.gpg"
        subprocess.run(
            [GPG, "--batch", "--yes", "--store", "--output", str(literal), str(payload)],
            check=True,
        )
        sink = io.BytesIO()
        with pytest.raises(TransferError) as raised:
            GpgCipher().decrypt(literal, sink)
        assert raised.value.key == "transfer.not_passphrase_encrypted"
    finally:
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"], check=False)
        shutil.rmtree(home, ignore_errors=True)


def test_real_gpg_encrypted_snapshot_cli_new_round_trip(tmp_path: Path, monkeypatch):
    # Keep the Unix-domain gpg-agent socket path short (macOS path limit).
    home = Path(tempfile.mkdtemp(dir="/tmp", prefix="dgpg"))
    home.chmod(0o700)
    monkeypatch.setenv("GNUPGHOME", str(home))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(transfer, "GpgCipher", LoopbackCipher)
    root = tmp_path / "drystone" / "projects"
    source = create_project(make_project("source", language="en"), base=root)
    sealed(source, "captured", datetime.now(UTC))
    encrypted = tmp_path / "encrypted.tar.gpg"
    try:
        out, err = io.StringIO(), io.StringIO()
        assert (
            main(["snapshot", "export", "source", "--output", str(encrypted)], out=out, err=err)
            == 0
        ), err.getvalue()
        assert encrypted.stat().st_mode & 0o777 == 0o600
        out, err = io.StringIO(), io.StringIO()
        assert (
            main(["snapshot", "import", str(encrypted), "--new", "offline"], out=out, err=err) == 0
        ), err.getvalue()
        target = root / "offline"
        assert load_project("offline", base=root).imported
        assert current_snapshot(source) == current_snapshot(target)
        assert (target / "snapshots" / "captured" / "hashes.json").read_bytes() == (
            source / "snapshots" / "captured" / "hashes.json"
        ).read_bytes()
    finally:
        try:
            subprocess.run(
                [shutil.which("gpgconf") or "gpgconf", "--homedir", str(home), "--kill", "all"],
                capture_output=True,
                check=False,
                timeout=30,
            )
        finally:
            shutil.rmtree(home)
