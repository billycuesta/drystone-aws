import json
import os
import stat

from drystone.core.runlog import MAX_RUN_LOGS, RunLog, current_runlog, redact_secrets


def read_events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_runlog_permissions_append_flush_and_run_end(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    with RunLog(command="collect", args=["collect"]) as log:
        log.run_start(version="1.2.3", git_commit=None)
        assert stat.S_IMODE(log.directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(log.path.stat().st_mode) == 0o600
        assert read_events(log.path)[0]["event"] == "run_start"
        log.run_end(exit_code=7, duration_ms=12)
        events = read_events(log.path)
    assert [event["event"] for event in events] == ["run_start", "run_end"]
    assert events[-1]["exit_code"] == 7


def test_rotation_keeps_newest_50(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    logs_dir = tmp_path / "drystone" / "logs"
    logs_dir.mkdir(parents=True)
    for index in range(MAX_RUN_LOGS + 7):
        path = logs_dir / f"20260101T0000{index:02d}Z-1.jsonl"
        path.write_text("{}\n", encoding="utf-8")
        os.utime(path, (index, index))

    with RunLog(command="collect", args=["collect"]):
        pass

    files = sorted(logs_dir.glob("*.jsonl"), key=lambda path: path.stat().st_mtime)
    assert len(files) == MAX_RUN_LOGS
    assert all("000000Z" not in path.name for path in files)


def test_redacts_secret_patterns_in_all_string_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    secrets = [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "aws_session_token=IQoJb3JpZ2luX2VjEHgaCXVzLWVhc3QtMSJGMEQCIFakeSessionToken",
        "x-amz-security-token=IQoJb3JpZ2luX2VjEHgaCXVzLWVhc3QtMSJGMEQCIFakeSessionToken",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret",
        "sk-ant-api03-exampleSecretTokenValue",
    ]
    payload = " :: ".join(secrets) + " arn:aws:iam::123456789012:role/Allowed"

    with RunLog(command="collect", args=["collect", payload]) as log:
        log.run_start(version="0", git_commit=None)
        try:
            raise RuntimeError(payload)
        except RuntimeError as exc:
            log.exception(exc)

    text = log.path.read_text(encoding="utf-8")
    for secret in secrets:
        assert secret not in text
    assert "[REDACTED]" in text
    assert "arn:aws:iam::123456789012:role/Allowed" in text
    assert redact_secrets("token " + secrets[0]) == "token [REDACTED]"


def test_redacts_named_secret_fields_and_long_base64_like_tokens():
    sts_token = "FwoGZXIvYXdzE" + ("Aa0/+=Bb1" * 36)
    assert len(sts_token) > 300

    cases = [
        (
            '{"SessionToken": "' + sts_token + '", "note": "safe"}',
            '"SessionToken": "[REDACTED]"',
        ),
        (
            "{'SecretAccessKey': '" + sts_token + "', 'note': 'safe'}",
            "'SecretAccessKey': '[REDACTED]'",
        ),
        ("SessionToken=" + sts_token + " ok", "SessionToken=[REDACTED] ok"),
        (
            "botocore.exceptions.ClientError: An error occurred with Authorization="
            + sts_token
            + " while calling AssumeRole",
            "Authorization=[REDACTED] while calling AssumeRole",
        ),
        (
            "Traceback (most recent call last):\n"
            '  File "collector.py", line 1, in collect\n'
            "Exception: {'X-Amz-Security-Token': '" + sts_token + "'}",
            "'X-Amz-Security-Token': '[REDACTED]'",
        ),
    ]

    for raw, expected in cases:
        redacted = redact_secrets(raw)
        assert sts_token not in redacted
        assert expected in redacted

    assert redact_secrets("prefix " + ("A" * 100) + " suffix") == "prefix [REDACTED] suffix"
    assert redact_secrets("AccessKeyId=AKIAIOSFODNN7EXAMPLE") == "AccessKeyId=[REDACTED]"
    assert redact_secrets("AccessKeyId=ABCDEFGHIJKLMNOPQRST") == "AccessKeyId=ABCDEFGHIJKLMNOPQRST"
    assert redact_secrets("note=non-secret-text") == "note=non-secret-text"


def test_redacts_entire_authorization_header_values():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature"
    cases = [
        ("Authorization: Bearer abc123def456ghi789", "Authorization: [REDACTED]"),
        (f"Authorization: Bearer {jwt}", "Authorization: [REDACTED]"),
        ("Authorization: Bearer a-b_c.d~e+f/g=", "Authorization: [REDACTED]"),
        ("Proxy-Authorization: Basic dXNlcjpwYXNz", "Proxy-Authorization: [REDACTED]"),
        (
            "Authorization: AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20261010/eu-west-1/sts/aws4_request,"
            "SignedHeaders=host;x-amz-date,Signature=0123456789abcdef",
            "Authorization: [REDACTED]",
        ),
        ('{"Authorization": "Bearer abc123def456ghi789"}', '"Authorization": "[REDACTED]"'),
        ("{'Proxy-Authorization': 'Basic dXNlcjpwYXNz'}", "'Proxy-Authorization': '[REDACTED]'"),
    ]

    for raw, expected in cases:
        redacted = redact_secrets(raw)
        assert expected in redacted
        assert "abc123def456ghi789" not in redacted
        assert "dXNlcjpwYXNz" not in redacted
        assert "Signature=0123456789abcdef" not in redacted
        assert jwt not in redacted


def test_redacts_authorization_values_for_all_header_forms():
    cases = [
        ("Authorization: token ghp_abcdef123456", "Authorization: [REDACTED]"),
        ("Authorization: Digest username=bob, response=abc", "Authorization: [REDACTED]"),
        ("Authorization=Bearer abc123", "Authorization=[REDACTED]"),
        ("Authorization = Bearer abc", "Authorization = [REDACTED]"),
        (
            "{'Authorization': b'AWS4-HMAC-SHA256 Credential=abc,Signature=def'}",
            "{'Authorization': b'[REDACTED]'}",
        ),
        (
            "{'proxy-authorization': 'token ghp_abcdef123456'}",
            "{'proxy-authorization': '[REDACTED]'}",
        ),
    ]

    for raw, expected in cases:
        redacted = redact_secrets(raw)
        assert redacted == expected
        assert redact_secrets(redacted) == expected
        assert "ghp_abcdef123456" not in redacted
        assert "username=bob" not in redacted
        assert "abc123" not in redacted
        assert "Credential=abc" not in redacted


def test_redacts_authorization_values_scheme_agnostically_and_idempotently():
    cases = [
        "Authorization: ApiKey sk_live_abc123",
        "Authorization=Negotiate YIIabc",
        "Authorization: AWS AKIDEXAMPLE:frJIUN8DYpKDtOLCwo",
        "Authorization: NTLM TlRMTVNTUAABAAA",
        'Authorization: Hawk id="abc", mac="def"',
        "(b'Authorization', b'Basic dXNlcjpwYXNz')",
        "{'Authorization': ['Basic dXNl']}",
        '("Proxy-Authorization", "X y")',
    ]
    leaked = [
        "sk_live_abc123",
        "YIIabc",
        "AKIDEXAMPLE",
        "frJIUN8DYpKDtOLCwo",
        "TlRMTVNTUAABAAA",
        "abc",
        "def",
        "dXNlcjpwYXNz",
        "dXNl",
        "X y",
    ]

    for raw in cases:
        redacted = redact_secrets(raw + "\nnext line stays")
        assert redact_secrets(redacted) == redacted
        assert "[REDACTED]" in redacted
        assert redacted.endswith("\nnext line stays")
        for secret in leaked:
            assert secret not in redacted


def test_bearer_rule_redacts_short_tokens_with_common_token_characters():
    redacted = redact_secrets("header Bearer a-b_c.d~e+f/g= trailer")

    assert redacted == "header Bearer [REDACTED] trailer"


def test_generic_secret_colon_keeps_capitalized_prose_value() -> None:
    message = "Error: Token: The security token included in the request is invalid"

    assert redact_secrets(message) == message


def test_generic_secret_fields_still_redact_actual_values() -> None:
    cases = [
        ("token: abc123", "token: [REDACTED]"),
        ("password: hunter2", "password: [REDACTED]"),
        ("Token: eyJhbGciOiJIUzI1NiJ9.payload", "Token: [REDACTED]"),
        ("token=The", "token=[REDACTED]"),
    ]

    for raw, expected in cases:
        assert redact_secrets(raw) == expected


def test_bare_40_character_secret_pattern_does_not_redact_paths():
    aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    path_line = 'File "/Users/alice/x/drystone/facts/iam/admin.py"'

    assert redact_secrets(aws_secret) == "[REDACTED]"
    assert redact_secrets(path_line) == path_line


def test_logger_surrogate_text_is_escaped_and_does_not_raise(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))

    with RunLog(command="verify", args=["verify", "snap\udcff"]) as log:
        log.run_start(version="0", git_commit=None)
        log.exception(RuntimeError("bad \udcff"))

    text = log.path.read_text(encoding="utf-8")
    assert "\\udcff" in text
    assert log.io_errors == 0


def test_logger_io_failures_are_swallowed_and_counted(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    log = RunLog(command="collect", args=["collect"])
    log.__enter__()
    try:

        def broken(*_args, **_kwargs):
            raise OSError("disk full")

        monkeypatch.setattr(log._file, "write", broken)
        log.event("custom")
        assert log.io_errors == 1
    finally:
        log.__exit__(None, None, None)


def test_current_runlog_defaults_to_noop_and_resets(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    current_runlog().event("outside")
    assert not (tmp_path / "drystone" / "logs").exists()
    with RunLog(command="collect", args=["collect"]) as log:
        assert current_runlog() is log
    current_runlog().event("outside-again")


def test_authorization_unquoted_value_keeps_prose_after_the_credential() -> None:
    """A single credential token must not swallow the rest of the line."""
    long_token = "FwoGZXIvYXdzE" + ("Aa0/+=Bb1" * 36)
    redacted = redact_secrets(
        "botocore ClientError with Authorization=" + long_token + " while calling AssumeRole"
    )

    assert redacted == (
        "botocore ClientError with Authorization=[REDACTED] while calling AssumeRole"
    )
    assert redact_secrets(redacted) == redacted
    assert long_token not in redacted


def test_authorization_unquoted_value_redacts_scheme_credential_and_param_lists() -> None:
    """Scheme + credential, and comma or semicolon separated parameter runs, all go."""
    cases = [
        "Authorization: Bearer abc123def456ghi789 then gave up",
        "Authorization: Digest username=Mufasa, realm=attest, nonce=xyz, response=abc then gave up",
        'Authorization: Hawk id="a", mac=deadbeef then gave up',
        "Authorization=AWS4-HMAC-SHA256 Credential=AKIA/20261010/eu-west-1/sts/aws4_request,"
        "SignedHeaders=host;x-amz-date,Signature=0123456789abcdef then gave up",
    ]

    for raw in cases:
        redacted = redact_secrets(raw)
        assert "[REDACTED] then gave up" in redacted
        assert redact_secrets(redacted) == redacted
        for secret in (
            "abc123def456ghi789",
            "Mufasa",
            "attest",
            "nonce=xyz",
            "response=abc",
            "deadbeef",
            "AKIA",
            "Signature=0123456789abcdef",
        ):
            assert secret not in redacted
