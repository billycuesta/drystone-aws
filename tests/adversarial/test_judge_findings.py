"""Regression tests for the defects the blind judges found in the privacy and audit code."""

import os
import stat
from pathlib import Path

import pytest

from drystone.audit.raw import RawApiRecorder
from drystone.cli.style import sanitize_text
from drystone.core.files import atomic_write_text
from drystone.core.runlog import redact_secrets
from drystone.privacy import PrivacyLeakError, Redactor, privacy_gate


@pytest.mark.parametrize("value", ["1234-5678-9012", "josé@acme.com", "o'brien@acme.com"])
def test_account_and_email_variants_are_redacted_and_gated(value):
    assert value not in Redactor().redact(f"owner {value} end")
    with pytest.raises(PrivacyLeakError):
        privacy_gate(f"owner {value} end")


@pytest.mark.parametrize(
    "text",
    [
        "DB_PASSWORD=hunter2",
        "PGPASSWORD=hunter2",
        "client_secret=hunter2",
        "api_key=hunter2",
        "access_token=ghp_hunter2",
        '{"access_token": "hunter2"}',
        "backup_AKIAIOSFODNN7EXAMPLE.csv",
        "AKIAIOSFODNN7EXAMPLE_rotated",
    ],
)
def test_secret_shapes_the_scrubber_used_to_miss(text):
    scrubbed = redact_secrets(text)

    assert "hunter2" not in scrubbed
    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed


@pytest.mark.parametrize(
    "text", ["password_enabled=true", "MinimumPasswordLength: 14", "PasswordLastUsed: 2026-01-01"]
)
def test_secret_scrubber_keeps_non_secret_fields(text):
    assert redact_secrets(text) == text


def test_bidi_and_tag_characters_are_dropped_by_sanitize_text():
    hostile = "a؜b c d‮e\U000e0041f⁦g⁪h"

    assert sanitize_text(hostile) == "abcdefgh"


def test_two_kms_key_arns_keep_distinct_placeholders_and_restore_exactly():
    redactor = Redactor()
    one = "arn:aws:kms:eu-west-1:123456789012:key/aaaaaaaa-1111-2222-3333-444444444444"
    two = "arn:aws:kms:eu-west-1:123456789012:key/bbbbbbbb-1111-2222-3333-444444444444"

    first = redactor.redact(f"key {one}")
    second = redactor.redact(f"key {two}")

    assert first != second
    assert redactor.restore(first) == f"key {one}"
    assert redactor.restore(second) == f"key {two}"
    assert "__DRYSTONE_UUID" not in redactor.restore(first)


@pytest.mark.parametrize(
    "key", ["secretAccessKey", "sessionToken", "accessToken", "ServicePassword"]
)
def test_secret_member_names_are_matched_case_insensitively(tmp_path, key):
    from datetime import UTC, datetime

    now = datetime(2026, 10, 13, tzinfo=UTC)
    recorder = RawApiRecorder(tmp_path, clock=lambda: now, version="9")
    recorder.capture(
        service="sso",
        operation="GetRoleCredentials",
        region="eu-west-1",
        client_region="eu-west-1",
        endpoint_url=None,
        params={},
        started_at=now,
        finished_at=now,
        http_status=200,
        response_metadata={},
        response={"roleCredentials": {key: "hunter2-secret-value"}},
        error=None,
    )

    import gzip

    blob = b"".join(gzip.decompress(p.read_bytes()) for p in tmp_path.rglob("*.json.gz"))
    assert b"hunter2-secret-value" not in blob


def test_atomic_write_mode_follows_the_umask_and_never_widens_it(tmp_path):
    previous = os.umask(0o077)
    try:
        private = tmp_path / "private.json"
        atomic_write_text(private, "{}\n")
    finally:
        os.umask(previous)
    previous = os.umask(0o022)
    try:
        shared = tmp_path / "shared.json"
        atomic_write_text(shared, "{}\n")
    finally:
        os.umask(previous)

    assert stat.S_IMODE(os.stat(private).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(shared).st_mode) == 0o644


def test_gpg_paths_cannot_be_parsed_as_options(tmp_path, monkeypatch):
    import subprocess

    from drystone.audit import signing

    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.chdir(tmp_path)
    hostile = Path("--homedir=x")
    hostile.mkdir()
    (hostile / "hashes.json").write_text("{}")
    (hostile / "hashes.json.sig").write_text("sig")

    signing.sign_hashes(hostile)
    signing.verify_signature(hostile)

    for argv in seen:
        assert not any(arg.startswith("--homedir") for arg in argv)
