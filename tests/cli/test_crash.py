"""Tests for P4 crash reporting."""

from __future__ import annotations

import io
import ipaddress
import json
import stat
import subprocess
from json import JSONDecodeError
from pathlib import Path
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel, ValidationError

import drystone.crash.github as github
from drystone.ai.backends import AIError
from drystone.cli import main as cli_main
from drystone.core.errors import UserError
from drystone.core.runlog import RunLog
from drystone.crash import (
    EXPECTED_ERROR_TYPES,
    CrashContext,
    PrivacyLeakError,
    build_ai_prompt,
    is_expected_error,
    privacy_gate,
    redact_for_sharing,
    write_crash_bundle,
)
from drystone.crash.bundle import git_commit, render_report
from drystone.crash.redact import neutralize_untrusted


@pytest.fixture(autouse=True)
def _no_ci_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    """The crash flow treats CI as non-interactive; tests opt in to CI explicitly."""
    monkeypatch.delenv("CI", raising=False)
    # Exercise crash handling through a remaining command, not the retired collect CLI.
    monkeypatch.setattr(cli_main, "_verify", lambda *_args: ExplodingSession())


class TtyStringIO(io.StringIO):
    def __init__(self, text: str = "") -> None:
        super().__init__(text)
        self.prompts: list[str] = []

    def isatty(self) -> bool:
        return True

    def readline(self, *args: object, **kwargs: object) -> str:
        return super().readline(*args, **kwargs)


class ExplodingSession:
    region_name = "eu-west-1"

    def __init__(self, profile: str | None = None) -> None:
        raise RuntimeError(
            "boom for 123456789012 arn:aws:iam::123456789012:role/Admin "
            "alice@example.com 203.0.113.7 /Users/alice/customer-snapshot "
            "aws_secret_access_key=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN"
        )


def test_expected_error_set_is_explicit() -> None:
    names = {typ.__name__ for typ in EXPECTED_ERROR_TYPES}
    assert {"ArgumentError", "KeyboardInterrupt", "SystemExit", "UserError"} <= names
    assert "ValueError" not in names
    assert "FileNotFoundError" not in names
    assert "PermissionError" not in names
    assert is_expected_error(UserError("missing snapshot"))
    assert is_expected_error(KeyboardInterrupt())
    assert not is_expected_error(RuntimeError("bug"))


def test_classifier_does_not_hide_programming_and_validation_errors() -> None:
    class Model(BaseModel):
        value: int

    with pytest.raises(ValidationError) as validation_error:
        Model(value="not-int")
    cases: list[BaseException] = [
        validation_error.value,
        JSONDecodeError("bad json", "{", 0),
        KeyError("profile"),
        AttributeError("evidence key not found"),
        ValueError("invalid internal state"),
    ]
    assert all(not is_expected_error(exc) for exc in cases)


def test_botocore_classifier_keeps_programming_errors_unexpected() -> None:
    botocore_exceptions = pytest.importorskip("botocore.exceptions")

    assert not is_expected_error(botocore_exceptions.ParamValidationError(report="bad param"))
    assert not is_expected_error(botocore_exceptions.BotoCoreError())


def test_botocore_classifier_marks_user_actionable_and_throttling_errors_expected() -> None:
    botocore_exceptions = pytest.importorskip("botocore.exceptions")

    assert is_expected_error(botocore_exceptions.NoCredentialsError())
    assert is_expected_error(botocore_exceptions.ProfileNotFound(profile="missing"))
    throttling = botocore_exceptions.ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "slow down"}},
        "ListBuckets",
    )
    request_limit = botocore_exceptions.ClientError(
        {"Error": {"Code": "RequestLimitExceeded", "Message": "slow down"}},
        "DescribeInstances",
    )
    assert is_expected_error(throttling)
    assert is_expected_error(request_limit)


def test_git_commit_never_runs_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("subprocess must not be used for crash git commit detection")

    monkeypatch.setattr("subprocess.run", forbidden)

    assert git_commit() is None


def test_bundle_redacts_profile_equals_aws_profile_and_relative_snapshot_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AWS_PROFILE", "env-prod")
    Path("snapshot-prod").mkdir()
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        runlog.run_start(version="0.1.0", git_commit=None)
        bundle = write_crash_bundle(
            RuntimeError("env-prod client-eq snapshot-prod"),
            runlog=runlog,
            command="collect",
            args=["collect", "snapshot-prod", "--profile=client-eq"],
            bundle_dir=tmp_path / "crash" / "run-1",
        )
    payload = json.loads(bundle.bundle_path.read_text())
    text = bundle.report_path.read_text()
    combined = json.dumps(payload) + text
    assert "client-eq" not in combined
    assert "env-prod" not in combined
    assert "snapshot-prod" not in combined
    assert "<PROFILE_" in combined
    assert "<SNAPSHOT_1>" in combined


def test_bundle_redacts_relative_snapshot_path_arg_everywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    snapshot = "clients/acme/snap1"
    with RunLog(
        command="collect", args=["collect", snapshot], directory=tmp_path / "logs"
    ) as runlog:
        runlog.run_start(version="0.1.0", git_commit=None)
        runlog.event("before-crash", path=snapshot, detail=f"loading {snapshot}")
        try:
            raise RuntimeError(f"failed evaluating {snapshot}")
        except RuntimeError as exc:
            runlog.exception(exc)
            bundle = write_crash_bundle(
                exc,
                runlog=runlog,
                command="collect",
                args=["collect", snapshot],
                bundle_dir=tmp_path / "crash" / "run-1",
            )

    combined = bundle.bundle_path.read_text(encoding="utf-8") + bundle.report_path.read_text(
        encoding="utf-8"
    )
    assert "<SNAPSHOT_1>" in combined
    assert "clients" not in combined
    assert "acme" not in combined
    assert "snap1" not in combined


def test_unexpected_exception_writes_bundle_noninteractive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CI", "1")
    out = io.StringIO()
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=out, err=err)

    assert code == cli_main.EXIT_ERROR
    assert "drystone: error: boom" in err.getvalue()
    crash_dirs = list((tmp_path / "state" / "drystone" / "crash").iterdir())
    assert len(crash_dirs) == 1
    assert oct(stat.S_IMODE(crash_dirs[0].stat().st_mode)) == "0o700"
    bundle = crash_dirs[0] / "bundle.json"
    report = crash_dirs[0] / "report.md"
    assert oct(stat.S_IMODE(bundle.stat().st_mode)) == "0o600"
    assert oct(stat.S_IMODE(report.stat().st_mode)) == "0o600"
    payload = json.loads(bundle.read_text())
    assert payload["exception"]["type"] == "RuntimeError"
    assert payload["command"] == "verify"
    assert payload["args"] == ["verify", "snapshot"]
    assert len(payload["run_log_events"]) >= 2
    text = report.read_text()
    assert "Crash bundle" in text
    assert str(crash_dirs[0]) in err.getvalue()


def test_top_level_keyboard_interrupt_prints_interrupted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(
        cli_main,
        "_verify",
        lambda *args, **kwargs: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err)

    assert code == cli_main.EXIT_ERROR
    assert err.getvalue() == "drystone: interrupted\n"
    log_file = next((tmp_path / "state" / "drystone" / "logs").glob("*.jsonl"))
    events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert events[-1]["event"] == "run_end"
    assert events[-1]["exit_code"] == cli_main.EXIT_ERROR


def test_crash_bundle_survives_surrogate_in_args_and_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CI", "1")
    monkeypatch.setattr(
        cli_main,
        "_verify",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("bad \udcff")),
    )

    code = cli_main.main(
        ["verify", "snap\udcff"],
        out=io.StringIO(),
        err=io.StringIO(),
    )

    assert code == cli_main.EXIT_ERROR
    crash_dirs = list((tmp_path / "state" / "drystone" / "crash").iterdir())
    assert len(crash_dirs) == 1
    bundle = crash_dirs[0] / "bundle.json"
    report = crash_dirs[0] / "report.md"
    assert bundle.is_file()
    assert report.is_file()
    assert "\\udcff" in bundle.read_text(encoding="utf-8")
    assert "\\udcff" in report.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "exc",
    [
        UserError("missing snapshot"),
        UserError("AccessDenied: no"),
        KeyboardInterrupt(),
    ],
)
def test_expected_errors_do_not_start_crash_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(cli_main, "_verify", lambda *args, **kwargs: (_ for _ in ()).throw(exc))
    out = io.StringIO()
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=out, err=err)

    assert code == cli_main.EXIT_ERROR
    if isinstance(exc, KeyboardInterrupt):
        assert err.getvalue() == "drystone: interrupted\n"
    else:
        assert "drystone: error:" in err.getvalue()
    assert not (tmp_path / "state" / "drystone" / "crash").exists()


def test_redaction_preserves_python_paths_and_modules_but_redacts_hosts() -> None:
    redacted = redact_for_sharing(
        '  File "/tmp/drystone/facts/iam/admin.py", line 10, in check\n'
        '  File "/Users/alice/x/drystone/facts/iam/admin.py", line 10, in check\n'
        "drystone.facts.iam.admin botocore.exceptions pydantic.main "
        "db1.acme-corp.com api.acme.io"
    )
    assert 'File "<PATH>/drystone/facts/iam/admin.py", line 10' in redacted
    assert "alice" not in redacted
    assert "admin.py" in redacted
    assert "drystone.facts.iam.admin" in redacted
    assert "botocore.exceptions" in redacted
    assert "pydantic.main" in redacted
    assert "db1.acme-corp.com" not in redacted
    assert "api.acme.io" not in redacted
    assert redacted.count("<HOST_") == 2


def test_redaction_keeps_dotted_python_identifiers_but_redacts_known_hosts() -> None:
    raw = (
        "    runlog.exception(exc)\n"
        "json.decoder.JSONDecodeError: Expecting value\n"
        "ssl.SSLError self.client.get( urllib3.exceptions.ProtocolError: Boom\n"
        "db1.acme-corp.com api.acme.io host.internal ip-10-0-1-5.ec2.internal"
    )

    redacted = redact_for_sharing(raw)

    assert "runlog.exception(exc)" in redacted
    assert "json.decoder.JSONDecodeError: Expecting value" in redacted
    assert "ssl.SSLError" in redacted
    assert "self.client.get(" in redacted
    assert "urllib3.exceptions.ProtocolError: Boom" in redacted
    assert "db1.acme-corp.com" not in redacted
    assert "api.acme.io" not in redacted
    assert "host.internal" not in redacted
    assert "ip-10-0-1-5.ec2.internal" not in redacted
    assert redacted.count("<HOST_") == 4


def test_redaction_is_adversarial_and_consistent(tmp_path: Path) -> None:
    redacted = redact_for_sharing(
        "acct 123456789012 arn:aws:iam::123456789012:role/team/Admin "
        "arn:aws:iam::210987654321:user/bob arn:aws:iam::123456789012:policy/sec/Power "
        "email alice@example.com ips 203.0.113.10 2001:db8::1 host customer.example.com "
        "/Users/alice/projects/snapshots/prod-2026 /home/bob/foo "
        "--profile client-prod token=secret AKIAABCDEFGHIJKLMNOP "  # gitleaks:allow
        "arn:aws:s3:::client-private-bucket/path",
        snapshot_paths=[tmp_path / "prod-2026"],
        profiles=["client-prod"],
    )
    assert "123456789012" not in redacted and "210987654321" not in redacted
    assert redacted.count("<ACCOUNT_1>") >= 2
    assert "<ACCOUNT_2>" in redacted
    assert "role/<ROLE_1>" in redacted
    assert "user/<USER_1>" in redacted
    assert "policy/<POLICY_1>" in redacted
    assert "<EMAIL_1>" in redacted
    assert "<IP_1>" in redacted and "<IP_2>" in redacted
    assert "customer.example.com" not in redacted and "<HOST_1>" in redacted
    assert "/Users/alice" not in redacted and "/home/bob" not in redacted
    assert "--profile <PROFILE_1>" in redacted
    assert "[REDACTED]" in redacted
    assert "client-private-bucket" not in redacted


def test_report_redacts_default_bundle_home_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", "/Users/alice")
    payload = {
        "exception": {"type": "RuntimeError", "message": "boom", "traceback": "trace"},
        "version": "0.1.0",
        "git_commit": None,
        "command": "collect",
        "args": ["collect"],
        "run_log_events": [],
    }
    report = render_report(payload, Path("/Users/alice/.local/state/drystone/crash/run-1"))
    assert "Bundle: `<PATH>/drystone/crash/run-1`" in report
    assert "/Users/alice" not in report


def test_redacts_paths_after_general_non_word_predecessors() -> None:
    cases = [
        "x;/Users/bob/Clients/Acme/y",
        "{/Volumes/Acme/x}",
        "a|/srv/Acme/x",
        "\u00a0/Users/bob/Clients/Acme/x",
        "\u2018/Users/bob/Clients/Acme\u2019",
        "&/Users/bob/Clients/Acme/x",
        "!/Users/bob/Clients/Acme/x",
        "*/Users/bob/Clients/Acme/x",
    ]

    for raw in cases:
        redacted = redact_for_sharing(raw)
        assert "Acme" not in redacted
        assert "Clients" not in redacted
        assert "bob" not in redacted
        privacy_gate(redacted)
        with pytest.raises(PrivacyLeakError):
            privacy_gate(raw)


def test_path_matcher_does_not_start_inside_redaction_placeholders() -> None:
    privacy_gate("already <PATH_1>/evidence/snapshot.json")


@pytest.mark.parametrize(
    ("raw", "expected_placeholder"),
    [
        ("cidr 10.0.0.0/16", "cidr <IP_1>"),
        ("cidr 2001:db8::/32", "cidr <IP_1>"),
    ],
)
def test_cidr_redaction_keeps_prefix_with_ip_not_path(raw: str, expected_placeholder: str) -> None:
    redacted = redact_for_sharing(raw)

    assert redacted == expected_placeholder
    assert "<PATH" not in redacted
    privacy_gate(redacted)


@given(
    st.one_of(
        st.builds(
            lambda address, prefix: ipaddress.ip_network(f"{address}/{prefix}", strict=False),
            st.ip_addresses(v=4),
            st.integers(min_value=0, max_value=32),
        ),
        st.builds(
            lambda address, prefix: ipaddress.ip_network(f"{address}/{prefix}", strict=False),
            st.ip_addresses(v=6),
            st.integers(min_value=0, max_value=128),
        ),
    )
)
def test_cidr_redaction_property_never_emits_path_or_leaks_address(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> None:
    raw_network = str(network)
    redacted = redact_for_sharing(f"cidr {raw_network}")

    assert "<PATH" not in redacted
    assert str(network.network_address) not in redacted
    assert raw_network not in redacted
    privacy_gate(redacted)


def test_windows_home_paths_are_redacted_and_blocked() -> None:
    redacted = redact_for_sharing(r"C:\Users\bob\x C:/Users/Alice/y")
    assert redacted == "<PATH_1> <PATH_2>"
    privacy_gate(redacted)
    with pytest.raises(PrivacyLeakError):
        privacy_gate(r"C:\Users\bob\x")
    with pytest.raises(PrivacyLeakError):
        privacy_gate("C:/Users/Alice/y")


def test_bare_home_with_trailing_separator_redacts_and_passes_gate() -> None:
    redacted = redact_for_sharing("Cannot write to /Users/bob/ now")

    assert redacted == "Cannot write to ~/ now"
    privacy_gate(redacted)


def test_privacy_gate_aborts_on_home_path_leaks() -> None:
    with pytest.raises(PrivacyLeakError):
        privacy_gate("/Users/alice/.local/state/drystone/crash/report.md")
    with pytest.raises(PrivacyLeakError):
        privacy_gate("/home/alice/.local/state/drystone/crash/report.md")
    with pytest.raises(PrivacyLeakError):
        privacy_gate(r"C:\\Users\\alice\\AppData\\Local\\drystone\\report.md")


def test_privacy_gate_accepts_json_escaped_newline_in_run_log_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    def crash_with_newline_source() -> None:
        value = "a\nb"
        value.split("\n")
        raise RuntimeError("boom")

    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        runlog.run_start(version="0.1.0", git_commit=None)
        try:
            crash_with_newline_source()
        except RuntimeError as exc:
            runlog.exception(exc)
            bundle = write_crash_bundle(
                exc,
                runlog=runlog,
                command="collect",
                args=["collect"],
                bundle_dir=tmp_path / "crash" / "run-1",
            )

    report = bundle.report_path.read_text(encoding="utf-8")
    assert "\\n" in report
    privacy_gate(report)
    privacy_gate(r"""x.split("\\n")""")


def test_privacy_gate_aborts_on_remaining_leaks() -> None:
    with pytest.raises(PrivacyLeakError):
        privacy_gate("still has 123456789012")
    with pytest.raises(PrivacyLeakError):
        privacy_gate("arn:aws:iam::123456789012:role/Admin")
    with pytest.raises(PrivacyLeakError):
        privacy_gate("alice@example.com")
    with pytest.raises(PrivacyLeakError):
        privacy_gate("203.0.113.10")
    privacy_gate("account <ACCOUNT_1> role arn:aws:iam::<ACCOUNT_1>:role/<ROLE_1>")


def test_confirmations_default_no_and_no_tty_never_prompts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("CI", raising=False)
    stdin = TtyStringIO("\n\n")
    out = TtyStringIO()
    err = TtyStringIO()
    monkeypatch.setattr("drystone.crash.flow.sys.stdin", stdin)
    monkeypatch.setattr("drystone.crash.github.shutil.which", lambda name: "/usr/bin/gh")
    calls: list[list[str]] = []
    monkeypatch.setattr(
        "drystone.crash.github.subprocess.run",
        lambda argv, **kw: calls.append(argv) or SimpleNamespace(returncode=0, stderr=""),
    )

    code = cli_main.main(["verify", "snapshot"], out=out, err=err)

    assert code == cli_main.EXIT_ERROR
    assert "Analyse the crash with AI? [y/N]" in err.getvalue()
    assert "Open a GitHub issue with this report? [y/N]" in err.getvalue()
    assert "[y/N]" not in out.getvalue()
    # Provenance lookup of the build commit shells out to git; only gh must stay unused.
    assert [call for call in calls if call[0] != "git"] == []

    out2 = io.StringIO()
    err2 = io.StringIO()
    cli_main.main(["verify", "snapshot"], out=out2, err=err2)
    assert "[y/N]" not in out2.getvalue() + err2.getvalue()


def test_ai_unavailable_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _bundle_context(tmp_path, monkeypatch)
    stdin = TtyStringIO("y\n\n")
    out = TtyStringIO()
    monkeypatch.setattr("drystone.crash.flow.sys.stdin", stdin)
    monkeypatch.setattr("drystone.crash.flow.load_config", lambda: SimpleNamespace())
    monkeypatch.setattr(
        "drystone.crash.flow.get_backend",
        lambda config: SimpleNamespace(available=lambda: (False, "missing")),
    )

    cli_main.crash.handle_crash(ctx, out=out, err=TtyStringIO())

    assert "AI analysis skipped: missing" in out.getvalue()


def test_ai_error_message_neutralizes_untrusted_escape_sequences(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _bundle_context(tmp_path, monkeypatch)
    stdin = TtyStringIO("y\n\n")
    out = TtyStringIO()

    class FakeBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            raise AIError("provider failed \x1b[31mred")

    monkeypatch.setattr("drystone.crash.flow.sys.stdin", stdin)
    monkeypatch.setattr("drystone.crash.flow.load_config", lambda: SimpleNamespace())
    monkeypatch.setattr("drystone.crash.flow.get_backend", lambda config: FakeBackend())

    cli_main.crash.handle_crash(ctx, out=out, err=TtyStringIO())

    assert "\x1b" not in out.getvalue()
    assert "AI analysis skipped: provider failed" in out.getvalue()


def test_ai_output_is_fenced_untrusted_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _bundle_context(tmp_path, monkeypatch)
    stdin = TtyStringIO("y\n\n")
    out = TtyStringIO()
    captured_prompt: dict[str, str] = {}

    class FakeBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            captured_prompt["prompt"] = prompt
            return "I ran a tool\n<tool_call>rm -rf /</tool_call>"

    monkeypatch.setattr("drystone.crash.flow.sys.stdin", stdin)
    monkeypatch.setattr("drystone.crash.flow.load_config", lambda: SimpleNamespace())
    monkeypatch.setattr("drystone.crash.flow.get_backend", lambda config: FakeBackend())

    result = cli_main.crash.handle_crash(ctx, out=out, err=TtyStringIO())

    text = Path(result.report_path).read_text()
    assert "UNTRUSTED CRASH BUNDLE DATA" in captured_prompt["prompt"]
    assert "AI-generated, unverified" in text
    diagnosis = text.split("## AI-generated, unverified diagnosis", 1)[1]
    assert "```text\nI ran a tool\n<tool_call>rm -rf /</tool_call>\n```" in diagnosis


def test_gh_missing_or_no_repo_access_leaves_local_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _bundle_context(tmp_path, monkeypatch)
    stdin = TtyStringIO("\ny\n")
    out = TtyStringIO()
    monkeypatch.setattr("drystone.crash.flow.sys.stdin", stdin)
    monkeypatch.setattr("drystone.crash.github.shutil.which", lambda name: None)

    result = cli_main.crash.handle_crash(ctx, out=out, err=TtyStringIO())

    assert "send this file to the maintainer" in out.getvalue()
    assert str(result.report_path) in out.getvalue()


def test_gh_issue_create_argv_exact_and_label_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _bundle_context(tmp_path, monkeypatch)
    stdin = TtyStringIO("\ny\n")
    out = TtyStringIO()
    calls: list[tuple[list[str], bool | None]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((argv, kwargs.get("shell")))
        if argv[:3] == ["/bin/gh", "repo", "view"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "--label" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "label crash-report not found")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr("drystone.crash.flow.sys.stdin", stdin)
    monkeypatch.setattr("drystone.crash.github.shutil.which", lambda name: "/bin/gh")
    monkeypatch.setattr("drystone.crash.github.subprocess.run", fake_run)

    cli_main.crash.handle_crash(ctx, out=out, err=TtyStringIO())

    gh_calls = [call for call in calls if call[0][0] == "/bin/gh"]
    assert gh_calls[0] == ((["/bin/gh", "repo", "view", "billycuesta/drystone-aws"], False))
    with_label = gh_calls[1][0]
    without_label = gh_calls[2][0]
    assert with_label == [
        "/bin/gh",
        "issue",
        "create",
        "--repo",
        "billycuesta/drystone-aws",
        "--title",
        "crash: RuntimeError in drystone.cli.main",
        "--body-file",
        str(calls[1][0][-3]) if False else str(ctx.bundle_dir / "report.md"),
        "--label",
        "crash-report",
    ]
    assert without_label == with_label[:-2]
    assert all(shell is False for _, shell in gh_calls)


def test_crash_flow_keyboard_interrupt_keeps_original_failure_and_logs_run_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(
        cli_main.crash,
        "handle_crash",
        lambda *args, **kwargs: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    out = io.StringIO()
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=out, err=err)

    assert code == cli_main.EXIT_ERROR
    assert "drystone: error: boom for" in err.getvalue()
    assert "crash report interrupted\n" in err.getvalue()
    assert "local bundle kept" not in err.getvalue()
    log_file = next((tmp_path / "state" / "drystone" / "logs").glob("*.jsonl"))
    events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert events[-1]["event"] == "run_end"
    assert events[-1]["exit_code"] == cli_main.EXIT_ERROR


def test_crash_flow_keyboard_interrupt_reports_kept_bundle_when_directory_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    def interrupt_after_bundle(ctx: CrashContext, **kwargs: object) -> None:
        bundle_dir = tmp_path / "state" / "drystone" / "crash" / f"run-{ctx.runlog.run_id}"
        bundle_dir.mkdir(parents=True)
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli_main.crash, "handle_crash", interrupt_after_bundle)
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err)

    assert code == cli_main.EXIT_ERROR
    assert "crash report interrupted; local bundle kept" in err.getvalue()


def test_gh_calls_use_timeouts_and_timeout_falls_back_to_local_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = tmp_path / "report.md"
    report.write_text("body", encoding="utf-8")
    out = io.StringIO()
    calls: list[tuple[list[str], int]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((argv, kwargs["timeout"]))
        if argv[:3] == ["/bin/gh", "repo", "view"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs["timeout"])

    monkeypatch.setattr(github.shutil, "which", lambda name: "/bin/gh")
    monkeypatch.setattr(github.subprocess, "run", fake_run)

    assert not github.open_issue(title="crash", report_path=report, out=out)
    assert calls[0] == ((["/bin/gh", "repo", "view", "billycuesta/drystone-aws"], 30))
    assert calls[1][0][:3] == ["/bin/gh", "issue", "create"]
    assert calls[1][1] == 60
    assert "send this file to the maintainer" in out.getvalue()


def test_gh_repo_view_oserror_falls_back_to_local_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = tmp_path / "report.md"
    report.write_text("body", encoding="utf-8")
    out = io.StringIO()
    monkeypatch.setattr(github.shutil, "which", lambda name: "/bin/gh")
    monkeypatch.setattr(
        github.subprocess, "run", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("boom"))
    )

    assert not github.open_issue(title="crash", report_path=report, out=out)
    assert "send this file to the maintainer" in out.getvalue()


def test_neutralize_untrusted_strips_extended_invisible_characters() -> None:
    invisible = (
        "\u061c\u00ad\u180e\u2028\u2029"
        + "".join(chr(code) for code in range(0x206A, 0x2070))
        + "".join(chr(code) for code in range(0xE0000, 0xE0080))
    )

    assert neutralize_untrusted(f"a{invisible}b") == "ab"


def test_error_lines_neutralize_untrusted_escape_sequences(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(
        cli_main,
        "_verify",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            RuntimeError("bad \x1b]8;;http://x\x1b\\link \x1b[31mred")
        ),
    )
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err)

    assert code == cli_main.EXIT_ERROR
    assert "\x1b" not in err.getvalue()
    assert "drystone: error: bad" in err.getvalue()


def test_crash_reporter_failed_line_neutralizes_untrusted_escape_sequences(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(
        cli_main.crash,
        "handle_crash",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("fail \x1b[31mred")),
    )
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err)

    assert code == cli_main.EXIT_ERROR
    assert "\x1b" not in err.getvalue()
    assert "crash reporter failed: fail" in err.getvalue()


def test_crash_flow_exception_does_not_mask_original_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(
        cli_main.crash,
        "handle_crash",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("crash flow failed")),
    )
    out = io.StringIO()
    err = io.StringIO()

    code = cli_main.main(["verify", "snapshot"], out=out, err=err)

    assert code == cli_main.EXIT_ERROR
    assert "boom for" in err.getvalue()
    assert "crash reporter failed" in err.getvalue()


def test_ai_prompt_marks_bundle_as_untrusted() -> None:
    prompt = build_ai_prompt("# Crash\nbody")
    assert "UNTRUSTED CRASH BUNDLE DATA" in prompt
    assert "```markdown" in prompt


def _bundle_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CrashContext:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    with RunLog(command="collect", args=["collect", "--profile", "client-prod"]) as runlog:
        runlog.run_start(version="0.1.0", git_commit=None)
        exc = RuntimeError("boom 123456789012 arn:aws:iam::123456789012:role/Admin")
        runlog.exception(exc)
        bundle = write_crash_bundle(
            exc,
            runlog=runlog,
            command="collect",
            args=["collect", "--profile", "client-prod"],
        )
    return CrashContext(
        exception=exc,
        runlog=runlog,
        command="collect",
        args=["collect", "--profile", "client-prod"],
        bundle_dir=bundle.bundle_dir,
    )


def test_saved_project_slug_name_and_profile_never_reach_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import UTC, datetime

    from drystone.project.models import ProjectModel
    from drystone.project.store import save_project

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    now = datetime(2025, 1, 1, tzinfo=UTC)
    (tmp_path / "data" / "drystone" / "projects" / "acme-prod").mkdir(parents=True)
    save_project(
        "acme-prod",
        ProjectModel(
            slug="acme-prod",
            name="Acme Holdings Ltd",
            account_id="123456789012",
            partition="aws",
            profile="acme-audit-profile",
            framework="none",
            created_at=now,
            last_opened_at=now,
        ),
    )
    with RunLog(command="audit", args=["audit", "acme-prod"], directory=tmp_path / "logs") as log:
        log.run_start(version="0.1.0", git_commit=None)
        exc = RuntimeError(
            "Project 'acme-prod' (Acme Holdings Ltd) failed with profile acme-audit-profile"
        )
        log.exception(exc)
        bundle = write_crash_bundle(
            exc, runlog=log, command="audit", args=["audit", "acme-prod"], bundle_dir=tmp_path / "b"
        )
    for text in (bundle.report_path.read_text(), bundle.bundle_path.read_text()):
        assert "acme-prod" not in text
        assert "Acme Holdings" not in text
        assert "acme-audit-profile" not in text
    privacy_gate(bundle.report_path.read_text())
