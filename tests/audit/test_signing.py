import json
import subprocess

import pytest

from drystone.ai.config import AIConfig, ConfigError, load_config, load_signing_config, save_config
from drystone.audit.signing import sign_hashes, verify_signature

VALIDSIG_LINE = "[GNUPG:] VALIDSIG " + "A" * 40 + " 2026-10-14 1 0 4 0 1 10 00\n"


def test_sign_hashes_uses_gpg_argv_without_shell(tmp_path, monkeypatch):
    (tmp_path / "hashes.json").write_text("{}\n", encoding="utf-8")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = sign_hashes(tmp_path, key_id="ABCDEF")

    assert result.ok
    argv, kwargs = calls[0]
    assert argv[:4] == ["gpg", "--detach-sign", "--armor", "--output"]
    assert "--batch" not in argv
    assert "--local-user" in argv
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 120


def test_sign_hashes_failure_is_warning(tmp_path, monkeypatch):
    (tmp_path / "hashes.json").write_text("{}\n", encoding="utf-8")

    def fake_run(argv, **kwargs):
        raise FileNotFoundError("gpg")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = sign_hashes(tmp_path)

    assert not result.ok
    assert "gpg" in result.message


def test_verify_signature_runs_gpg_when_signature_exists(tmp_path, monkeypatch):
    (tmp_path / "hashes.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "hashes.json.sig").write_text("sig", encoding="utf-8")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, VALIDSIG_LINE, "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = verify_signature(tmp_path)

    assert result.ok
    assert len(calls) == 1
    assert calls[0][0] == "gpg"
    assert "--verify" in calls[0]


def test_signing_config_rejects_key_id_option_injection(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps({"signing": {"method": "gpg", "key_id": "--homedir=/tmp/evil"}}),
        encoding="utf-8",
    )

    with pytest.raises(ConfigError):
        load_signing_config(path)


def test_ai_config_tolerates_and_preserves_signing_section(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps({"backend": "claude-code", "signing": {"method": "gpg", "key_id": "ABCDEF"}}),
        encoding="utf-8",
    )

    ai = load_config(path)
    signing = load_signing_config(path)
    save_config(ai or AIConfig(), path)

    assert ai == AIConfig()
    assert signing.method == "gpg"
    assert json.loads(path.read_text(encoding="utf-8"))["signing"]["key_id"] == "ABCDEF"


FPR = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
PRIMARY = "0123456789ABCDEF0123456789ABCDEF01234567"


def _validsig(signing=FPR, primary=PRIMARY):
    return (
        f"[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1234 Auditor\n"
        f"[GNUPG:] VALIDSIG {signing} 2026-10-14 1760400000 0 4 0 1 10 00 {primary}\n"
    )


def _signed_dir(tmp_path):
    (tmp_path / "hashes.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "hashes.json.sig").write_text("sig", encoding="utf-8")
    return tmp_path


def _fake_gpg(monkeypatch, stdout, returncode=0, stderr=""):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_verify_signature_requests_status_fd_without_shell(tmp_path, monkeypatch):
    calls = _fake_gpg(monkeypatch, _validsig())

    result = verify_signature(_signed_dir(tmp_path))

    assert result.ok
    argv, kwargs = calls[0]
    assert argv == [
        "gpg",
        "--batch",
        "--no-tty",
        "--no-auto-key-retrieve",
        "--no-auto-key-locate",
        "--status-fd",
        "1",
        "--verify",
        str(tmp_path / "hashes.json.sig"),
        str(tmp_path / "hashes.json"),
    ]
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 120


def test_verify_signature_valid_reports_signer(tmp_path, monkeypatch):
    _fake_gpg(monkeypatch, _validsig())

    result = verify_signature(_signed_dir(tmp_path))

    assert result.ok
    assert result.message == "valid"
    assert result.signer == FPR
    assert result.primary_signer == PRIMARY


def test_verify_signature_without_validsig_fails_even_with_exit_zero(tmp_path, monkeypatch):
    _fake_gpg(monkeypatch, "[GNUPG:] NEWSIG\n", stderr="gpg: WARNING: not a detached signature")

    result = verify_signature(_signed_dir(tmp_path))

    assert not result.ok
    assert "VALIDSIG" in result.message


def test_verify_signature_exit_zero_with_empty_status_fails(tmp_path, monkeypatch):
    _fake_gpg(monkeypatch, "")

    result = verify_signature(_signed_dir(tmp_path))

    assert not result.ok


@pytest.mark.parametrize(
    "line",
    [
        "[GNUPG:] BADSIG 1234 Auditor",
        "[GNUPG:] ERRSIG 1234 1 10 00 1760400000 9 ABCD",
        "[GNUPG:] EXPSIG 1234 Auditor",
        "[GNUPG:] EXPKEYSIG 1234 Auditor",
        "[GNUPG:] REVKEYSIG 1234 Auditor",
        "[GNUPG:] NODATA 3",
        "[GNUPG:] NO_PUBKEY 1234ABCD",
    ],
)
def test_verify_signature_fails_on_bad_status_even_with_validsig(tmp_path, monkeypatch, line):
    _fake_gpg(monkeypatch, _validsig() + line + "\n")

    result = verify_signature(_signed_dir(tmp_path))

    assert not result.ok
    assert result.signer is None


def test_verify_signature_badsig_nonzero_exit_fails(tmp_path, monkeypatch):
    _fake_gpg(monkeypatch, "[GNUPG:] BADSIG 1234 Auditor\n", returncode=1, stderr="bad")

    result = verify_signature(_signed_dir(tmp_path))

    assert not result.ok


def test_verify_signature_requires_exactly_one_validsig(tmp_path, monkeypatch):
    _fake_gpg(monkeypatch, _validsig() + _validsig(signing="1" * 40))

    result = verify_signature(_signed_dir(tmp_path))

    assert not result.ok


@pytest.mark.parametrize("error", [FileNotFoundError("gpg"), subprocess.TimeoutExpired("gpg", 120)])
def test_verify_signature_gpg_errors_fail(tmp_path, monkeypatch, error):
    def fake_run(argv, **kwargs):
        raise error

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = verify_signature(_signed_dir(tmp_path))

    assert not result.ok
    assert result.signer is None


@pytest.mark.parametrize(
    "expected",
    [FPR, PRIMARY, FPR.lower(), " ".join(PRIMARY[i : i + 4] for i in range(0, 40, 4)).lower()],
)
def test_verify_signature_expected_signer_matches(tmp_path, monkeypatch, expected):
    _fake_gpg(monkeypatch, _validsig())

    result = verify_signature(_signed_dir(tmp_path), expected_signer=expected)

    assert result.ok
    assert result.message == "valid"


def test_verify_signature_expected_signer_mismatch_shows_both(tmp_path, monkeypatch):
    _fake_gpg(monkeypatch, _validsig())
    other = "F" * 40

    result = verify_signature(_signed_dir(tmp_path), expected_signer=other)

    assert not result.ok
    assert other in result.message
    assert PRIMARY in result.message


def test_verify_signature_expected_signer_rejects_suffix_match(tmp_path, monkeypatch):
    _fake_gpg(monkeypatch, _validsig())

    result = verify_signature(_signed_dir(tmp_path), expected_signer=PRIMARY[-16:])

    assert not result.ok


def test_verify_signature_expected_signer_requires_signature(tmp_path, monkeypatch):
    calls = _fake_gpg(monkeypatch, _validsig())
    (tmp_path / "hashes.json").write_text("{}\n", encoding="utf-8")

    result = verify_signature(tmp_path, expected_signer=FPR)

    assert not result.ok
    assert "signature is required" in result.message
    assert calls == []


def test_verify_signature_unsigned_without_expected_signer_is_not_present(tmp_path):
    (tmp_path / "hashes.json").write_text("{}\n", encoding="utf-8")

    result = verify_signature(tmp_path)

    assert result.ok
    assert result.message == "not present"


def test_verify_signature_never_fetches_keys_from_the_network(tmp_path, monkeypatch):
    calls = _fake_gpg(monkeypatch, _validsig())

    verify_signature(_signed_dir(tmp_path))

    argv = calls[0][0]
    assert "--no-auto-key-retrieve" in argv
    assert "--no-auto-key-locate" in argv
