"""Regression tests for the Phase P closing /code-review findings."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import drystone.cli.main as cli_main
from drystone.ai.config import ConfigError
from drystone.core.runlog import command_from_args, latest_log_file, redact_secrets
from drystone.crash.classify import is_expected_error
from drystone.crash.gate import privacy_gate
from drystone.crash.metadata import snapshots_from
from drystone.crash.redact import Redactor


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))


# CR-1: the gate must accept text that redact_secrets already produced, including JSON escapes.


@pytest.mark.parametrize(
    "raw",
    [
        "request failed with token=abc123",
        "password=hunter2 then more",
        "Authorization: Bearer abc123def456ghi789",
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "aws_session_token=FwoGZXIvYXdzEAAaDIabc",
    ],
)
def test_redacted_text_is_stable_inside_json_and_passes_the_gate(raw: str) -> None:
    redacted = redact_secrets(raw)
    as_json = json.dumps([{"message": redacted, "traceback": redacted + "\n"}])
    assert redact_secrets(redacted) == redacted
    assert redact_secrets(as_json) == as_json
    privacy_gate(as_json)


# CR-6: unquoted secret values never cross a line break.


def test_authorization_and_secret_values_do_not_cross_newlines() -> None:
    text = "Authorization:\nTraceback (most recent call last)\ntoken=\nnext line"
    assert redact_secrets(text) == text


# CR-2: snapshot names are replaced as whole path components, never as substrings.


def test_snapshot_name_is_not_replaced_inside_other_words() -> None:
    redactor = Redactor(snapshot_paths=snapshots_from(["collect", "--output", "snapshots/prod"]))
    out = redactor.redact("production products snapshots/prod/x.json prod")
    assert "production products" in out
    assert "snapshots/prod" not in out
    assert out.endswith("<SNAPSHOT_2>") or "prod" not in out.split()[-1]


def test_dot_and_subcommands_are_not_snapshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "audit").mkdir()
    assert snapshots_from(["verify", "."]) == []
    assert snapshots_from(["collect", "--profile", "x"]) == []
    redactor = Redactor(snapshot_paths=snapshots_from(["verify", "."]))
    assert redactor.redact("drystone.core.evidence audit") == "drystone.core.evidence audit"


# CR-3: The no-argument entry point must work even without readable stdin.


def test_no_arguments_do_not_read_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    stdin = io.StringIO()
    stdin.close()
    monkeypatch.setattr("sys.stdin", stdin)
    out, err = io.StringIO(), io.StringIO()
    assert cli_main.main([], out=out, err=err) == cli_main.EXIT_OK
    assert err.getvalue() == ""
    assert "Crash bundle" not in out.getvalue()


# CR-4: configuration problems are user errors.


def test_config_error_is_expected() -> None:
    assert is_expected_error(ConfigError("bad config"))


def test_malformed_config_gives_one_line_error_without_crash_flow(tmp_path: Path) -> None:
    config_dir = tmp_path / "config" / "drystone"
    config_dir.mkdir(parents=True)
    (config_dir / "config.json").write_text("{not json", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert cli_main.main(["ai", "status"], out=out, err=err) == cli_main.EXIT_ERROR
    assert "drystone: error:" in err.getvalue()
    assert "Crash bundle" not in out.getvalue() + err.getvalue()


# CR-5: `drystone logs path` points at the previous run, not at itself.


def test_logs_path_reports_previous_run_log() -> None:
    cli_main.main(["ai", "status"], out=io.StringIO(), err=io.StringIO())
    previous = latest_log_file()
    assert previous is not None
    out = io.StringIO()
    cli_main.main(["logs", "path"], out=out, err=io.StringIO())
    assert f"Latest: {previous}" in out.getvalue()


# CR-8: crash diagnostics go to stderr, never into stdout data.


def test_crash_report_is_written_to_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli_main, "_verify", boom)
    out, err = io.StringIO(), io.StringIO()
    assert cli_main.main(["verify", "snapshot"], out=out, err=err) == cli_main.EXIT_ERROR
    assert out.getvalue() == ""
    assert "Crash bundle" in err.getvalue()


# CR-9: the command name skips leading global flags.


def test_command_from_args_skips_global_flags() -> None:
    assert command_from_args(["--no-color", "collect", "--profile", "x"]) == "collect"
    assert command_from_args(["--no-color"]) is None
