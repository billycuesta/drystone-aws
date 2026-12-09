import subprocess
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from drystone.audit.integrity import write_hashes
from drystone.audit.signing import SignatureResult
from drystone.cli import actions
from drystone.cli import main as cli_main
from drystone.cli.main import main
from drystone.core.evidence import (
    CollectionStatus,
    EvidenceEntry,
    EvidenceSnapshot,
    SnapshotManifest,
    save_snapshot,
)

NOW = datetime(2026, 10, 8, 12, tzinfo=UTC)
ORIGIN_WARNING = "warning: snapshot is only self-consistent; origin is NOT authenticated"
ORIGIN_ADVICE = " (use --root, --require-signature, or --signer)"


@pytest.mark.parametrize(
    ("root", "signature_valid", "expected"),
    [(None, False, False), ("trusted-root", False, True), (None, True, True)],
)
def test_public_origin_anchor(root, signature_valid, expected):
    report = SimpleNamespace(signature_valid=signature_valid)

    assert actions.has_origin_anchor(report, root) is expected
    assert cli_main.has_origin_anchor is actions.has_origin_anchor


def make_snapshot(path):
    snapshot = EvidenceSnapshot(
        manifest=SnapshotManifest(
            account_id="123456789012",
            partition="aws",
            regions=("eu-west-1",),
            started_at=NOW,
            finished_at=NOW,
            drystone_version="0.0.0",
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
    save_snapshot(snapshot, path)
    return snapshot


def test_verify_command_prints_table_and_root(tmp_path, capsys):
    make_snapshot(tmp_path)
    hashes = write_hashes(tmp_path)

    code = main(["verify", str(tmp_path), "--root", hashes.root])

    out = capsys.readouterr().out
    assert code == 0
    assert "root match" in out
    assert f"Root: {hashes.root}" in out
    assert "Derived files:" not in out


def test_verify_notifies_that_conversations_are_not_covered(tmp_path, capsys):
    make_snapshot(tmp_path)
    conversations = tmp_path / "conversations"
    conversations.mkdir()
    (conversations / "x.jsonl").write_text('{"turn":1}\n', encoding="utf-8")
    write_hashes(tmp_path)

    assert main(["verify", str(tmp_path)]) == 0

    output = capsys.readouterr().out
    assert "Derived files: conversations/ — NOT covered by evidence root or signature" in output


def test_verify_notifies_that_live_reads_are_not_covered(tmp_path, capsys):
    make_snapshot(tmp_path)
    live = tmp_path / "live"
    live.mkdir()
    (live / "read-20261008T120000000000Z-0123456789abcdef.json").write_text(
        "{}\n", encoding="utf-8"
    )
    write_hashes(tmp_path)

    assert main(["verify", str(tmp_path)]) == 0

    output = capsys.readouterr().out
    assert "Derived files: live/ — NOT covered by evidence root or signature" in output


def test_rehashed_copy_is_locally_valid_but_not_authenticated(tmp_path, capsys):
    make_snapshot(tmp_path)
    original_root = write_hashes(tmp_path).root
    # Simulate replacement of evidence and hashes.json together, without a trusted anchor.
    evidence = next((tmp_path / "evidence").rglob("*.json"))
    evidence.write_text(evidence.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    write_hashes(tmp_path)

    assert main(["verify", str(tmp_path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[-1] == ORIGIN_WARNING + ORIGIN_ADVICE
    assert lines[-2].startswith("Root: ")
    assert lines.count(ORIGIN_WARNING + ORIGIN_ADVICE) == 1
    assert main(["verify", str(tmp_path), "--root", original_root]) == 1
    assert "root match: FAIL" in capsys.readouterr().out
    assert main(["verify", str(tmp_path), "--require-signature"]) == 1
    assert "signature: FAIL missing signature" in capsys.readouterr().out


def test_verify_matching_root_is_anchored_without_warning(tmp_path, capsys):
    make_snapshot(tmp_path)
    root = write_hashes(tmp_path).root

    assert main(["verify", str(tmp_path), "--root", root]) == 0
    assert ORIGIN_WARNING not in capsys.readouterr().out


def test_verify_external_root_mismatch_fails(tmp_path, capsys):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)

    assert main(["verify", str(tmp_path), "--root", "0" * 64]) == 1
    assert "root match: FAIL" in capsys.readouterr().out


def test_verify_command_fails_bad_snapshot(tmp_path, capsys):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)
    (tmp_path / "extra.txt").write_text("x", encoding="utf-8")

    code = main(["verify", str(tmp_path)])

    assert code == 1
    assert "FAIL" in capsys.readouterr().out


def test_verify_require_signature_fails_when_signature_missing(tmp_path, capsys):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)

    code = main(["verify", str(tmp_path), "--require-signature"])

    assert code == 1
    out = capsys.readouterr().out
    assert "signature: FAIL missing signature" in out


def test_verify_allows_unsigned_snapshot_without_require_signature(tmp_path, capsys):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)

    code = main(["verify", str(tmp_path)])

    assert code == 0
    out = capsys.readouterr().out
    assert "signature: OK not present" in out


def test_verify_bad_signature_fails_even_without_require_signature(tmp_path, capsys, monkeypatch):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)
    (tmp_path / "hashes.json.sig").write_text("bad sig", encoding="utf-8")

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "bad signature")

    monkeypatch.setattr(subprocess, "run", fake_run)

    code = main(["verify", str(tmp_path)])

    assert code == 1
    out = capsys.readouterr().out
    assert "signature: FAIL bad signature" in out


def test_verify_reports_malformed_hashes_json(tmp_path, capsys):
    make_snapshot(tmp_path)
    (tmp_path / "hashes.json").write_text("{not json", encoding="utf-8")

    code = main(["verify", str(tmp_path)])

    assert code == 1
    assert "FAIL" in capsys.readouterr().out


SIGNER = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
VALIDSIG = f"[GNUPG:] VALIDSIG {SIGNER} 2026-10-14 1 0 4 0 1 10 00 {SIGNER}\n"


def _signed_snapshot(tmp_path, monkeypatch, status=VALIDSIG):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)
    (tmp_path / "hashes.json.sig").write_text("sig", encoding="utf-8")

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, status, "")

    monkeypatch.setattr(subprocess, "run", fake_run)


def test_verify_prints_signer_for_valid_signature(tmp_path, capsys, monkeypatch):
    _signed_snapshot(tmp_path, monkeypatch)

    code = main(["verify", str(tmp_path)])

    assert code == 0
    assert f"signature: OK valid (signer {SIGNER})" in capsys.readouterr().out


def test_verify_signer_accepts_matching_fingerprint(tmp_path, capsys, monkeypatch):
    _signed_snapshot(tmp_path, monkeypatch)

    code = main(["verify", str(tmp_path), "--signer", SIGNER.lower()])

    assert code == 0
    assert f"signer {SIGNER})" in capsys.readouterr().out


def test_signature_anchor_does_not_depend_on_display_wording(tmp_path, capsys, monkeypatch):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)
    monkeypatch.setattr(
        "drystone.audit.integrity.verify_signature",
        lambda *args, **kwargs: SignatureResult(True, "cryptographically verified", signer=SIGNER),
    )

    assert main(["verify", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert f"signature: OK cryptographically verified (signer {SIGNER})" in output
    assert ORIGIN_WARNING not in output


def test_signed_snapshot_authenticates_verify(tmp_path, capsys, monkeypatch):
    _signed_snapshot(tmp_path, monkeypatch)

    assert main(["verify", str(tmp_path)]) == 0
    assert ORIGIN_WARNING not in capsys.readouterr().out


def test_verify_signer_mismatch_fails(tmp_path, capsys, monkeypatch):
    _signed_snapshot(tmp_path, monkeypatch)

    code = main(["verify", str(tmp_path), "--signer", "F" * 40])

    assert code == 1
    out = capsys.readouterr().out
    assert "signature: FAIL" in out
    assert "F" * 40 in out
    assert SIGNER in out


def test_verify_signer_requires_signature(tmp_path, capsys):
    make_snapshot(tmp_path)
    write_hashes(tmp_path)

    code = main(["verify", str(tmp_path), "--signer", SIGNER])

    assert code == 1
    assert "signature: FAIL" in capsys.readouterr().out


def test_verify_rejects_invalid_signer_before_reading_files(tmp_path, capsys, monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("must not run gpg or read the snapshot")

    monkeypatch.setattr(subprocess, "run", boom)

    with pytest.raises(SystemExit) as exit_info:
        main(["verify", str(tmp_path / "missing"), "--signer", "not-hex"])

    assert exit_info.value.code == 2
    assert "signer" in capsys.readouterr().err


def test_verify_for_load_cache_is_keyed_by_root_signature_and_signer(tmp_path, monkeypatch):
    import io

    from drystone.audit.integrity import VerificationReport

    (tmp_path / "hashes.json").write_text("{}", encoding="utf-8")
    calls = []

    def fake_verify(
        snapshot_dir, expected_root=None, *, require_signature=False, expected_signer=None
    ):
        calls.append((expected_root, require_signature, expected_signer))
        return VerificationReport(root=expected_root, categories={})

    monkeypatch.setattr(actions, "verify_snapshot", fake_verify)
    cache = {}
    err = io.StringIO()

    actions.verify_for_load(tmp_path, err, verification_cache=cache)
    actions.verify_for_load(tmp_path, err, verification_cache=cache)
    assert len(calls) == 1  # identical request reuses the report

    actions.verify_for_load(tmp_path, err, root="abc", verification_cache=cache)
    actions.verify_for_load(tmp_path, err, require_signature=True, verification_cache=cache)
    actions.verify_for_load(tmp_path, err, signer="SHA256:x", verification_cache=cache)
    assert calls == [
        (None, False, None),
        ("abc", False, None),
        (None, True, None),
        (None, True, "SHA256:x"),
    ]
