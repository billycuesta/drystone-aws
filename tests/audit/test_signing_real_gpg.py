from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from drystone.audit.integrity import write_hashes
from drystone.audit.signing import sign_hashes, verify_signature
from drystone.cli.main import main
from drystone.core.evidence import save_snapshot
from tests.audit.test_integrity import make_snapshot

GPG = shutil.which("gpg")
pytestmark = pytest.mark.skipif(GPG is None, reason="gpg is not installed")


def _isolated_home(monkeypatch: pytest.MonkeyPatch) -> Path:
    home = Path(tempfile.mkdtemp(dir="/tmp", prefix="dgpg"))
    home.chmod(0o700)
    monkeypatch.setenv("GNUPGHOME", str(home))
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    return home


def _run_gpg(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    assert GPG is not None
    return subprocess.run(
        [GPG, "--homedir", str(home), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _make_key(home: Path) -> str:
    _run_gpg(
        home,
        "--batch",
        "--pinentry-mode",
        "loopback",
        "--passphrase",
        "",
        "--quick-generate-key",
        "Drystone Test <test@example.invalid>",
        "ed25519",
        "sign",
        "never",
    )
    listing = _run_gpg(home, "--batch", "--with-colons", "--list-keys")
    fingerprints = []
    for line in listing.stdout.splitlines():
        fields = line.split(":")
        if fields[0] == "fpr":
            fingerprints.append(fields[9])
    assert len(fingerprints) == 1
    return fingerprints[0]


@pytest.fixture
def isolated_gpg(monkeypatch: pytest.MonkeyPatch):
    home = _isolated_home(monkeypatch)
    try:
        fingerprint = _make_key(home)
        yield home, fingerprint
    finally:
        assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
        assert GPG is not None
        subprocess.run(
            [shutil.which("gpgconf") or "gpgconf", "--homedir", str(home), "--kill", "all"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        shutil.rmtree(home, ignore_errors=True)


def _snapshot_dir(target: Path) -> Path:
    save_snapshot(make_snapshot(), target)
    write_hashes(target)
    assert (target / "hashes.json").is_file()
    return target


def test_real_gpg_sign_and_verify_reports_key_fingerprint(
    tmp_path: Path, isolated_gpg: tuple[Path, str]
) -> None:
    home, fingerprint = isolated_gpg
    snapshot = _snapshot_dir(tmp_path / "snapshot")

    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    signed = sign_hashes(snapshot, key_id=fingerprint)
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    verified = verify_signature(snapshot, expected_signer=fingerprint)

    assert signed.ok, signed.message
    assert verified.ok, verified.message
    assert verified.signer == fingerprint


def test_real_gpg_verify_cli_accepts_expected_key_and_rejects_another(
    tmp_path: Path, isolated_gpg: tuple[Path, str]
) -> None:
    home, fingerprint = isolated_gpg
    snapshot = _snapshot_dir(tmp_path / "snapshot")
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    assert sign_hashes(snapshot, key_id=fingerprint).ok

    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    correct_code = main(
        ["verify", str(snapshot), "--signer", fingerprint], out=io.StringIO(), err=io.StringIO()
    )
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    wrong_code = main(
        ["verify", str(snapshot), "--signer", "F" * 40],
        out=io.StringIO(),
        err=io.StringIO(),
    )

    assert correct_code == 0
    assert wrong_code == 1


def test_real_gpg_detects_tampered_hashes_after_signing(
    tmp_path: Path, isolated_gpg: tuple[Path, str]
) -> None:
    home, fingerprint = isolated_gpg
    snapshot = _snapshot_dir(tmp_path / "snapshot")
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    assert sign_hashes(snapshot, key_id=fingerprint).ok
    (snapshot / "hashes.json").write_text('{"tampered":true}\n', encoding="utf-8")

    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    verified = verify_signature(snapshot)

    assert not verified.ok
    assert "BADSIG" in verified.message or "bad signature" in verified.message.lower()


@pytest.mark.parametrize("format", ["clearsign", "inline"])
def test_real_gpg_rejects_non_detached_signature_files(
    tmp_path: Path, isolated_gpg: tuple[Path, str], format: str
) -> None:
    home, fingerprint = isolated_gpg
    snapshot = _snapshot_dir(tmp_path / "snapshot")
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    assert sign_hashes(snapshot, key_id=fingerprint).ok
    option = "--clearsign" if format == "clearsign" else "--sign"
    _run_gpg(
        home,
        "--batch",
        "--yes",
        "--pinentry-mode",
        "loopback",
        "--passphrase",
        "",
        "--local-user",
        fingerprint,
        "--armor",
        option,
        "--output",
        str(snapshot / "hashes.json.sig"),
        str(snapshot / "hashes.json"),
    )

    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    verified = verify_signature(snapshot)

    assert not verified.ok


def test_real_gpg_unsigned_snapshot_keeps_optional_signature_behavior(
    tmp_path: Path, isolated_gpg: tuple[Path, str]
) -> None:
    home, _fingerprint = isolated_gpg
    snapshot = _snapshot_dir(tmp_path / "snapshot")

    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    optional = verify_signature(snapshot)
    assert Path(os.environ["GNUPGHOME"]).resolve() == home.resolve()
    required = verify_signature(snapshot, expected_signer="A" * 40)

    assert optional.ok
    assert optional.message == "not present"
    assert not required.ok
    assert "required" in required.message
