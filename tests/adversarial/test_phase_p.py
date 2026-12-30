"""Phase P adversarial privacy closing tests."""

from __future__ import annotations

import io
import re
import stat
import sys
from json import JSONDecodeError
from pathlib import Path
from types import SimpleNamespace
from typing import TextIO

import pytest
from pydantic import BaseModel, ValidationError

from drystone.core.errors import UserError
from drystone.core.runlog import RunLog, redact_secrets
from drystone.crash import flow
from drystone.crash.bundle import write_crash_bundle
from drystone.crash.classify import is_expected_error
from drystone.crash.gate import PrivacyLeakError, privacy_gate
from drystone.crash.redact import Redactor, neutralize_untrusted, redact_for_sharing
from drystone.crash.types import CrashContext

AWS_KEY = "AKIAABCDEFGHIJKLMNOP"  # gitleaks:allow
AWS_KEY2 = "ASIAABCDEFGHIJKLMNOP"  # gitleaks:allow
SECRET_40 = "Abcdefghij1234567890ABCDEFGHIJklmnOpqrst"  # gitleaks:allow
STS_TOKEN = "A" * 320
ACCOUNT = "123456789012"
ACCOUNT2 = "210987654321"
EMAIL = "alice@example.com"
IPV4 = "203.0.113.10"
IPV6 = "2001:db8::1"
HOST = "db1.customer.example.com"
HOME_POSIX = "/Users/alice/project"
HOME_LOWER = "/users/Bob/y"
HOME_HOME_UPPER = "/HOME/alice/z"
HOME_WIN = r"C:\Users\alice\project"
HOME_WIN_LOWER = "c:/users/Bob/y"
PROFILE = "client-prod"
SNAPSHOT = "snapshot-prod"


class TtyStringIO(io.StringIO):
    """StringIO that looks like a TTY to the crash flow."""

    def isatty(self) -> bool:
        return True


# ---------------------------------------------------------------------------
# A. Secrets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "text", "needle"),
    [
        ("aws-access-key-json", f'{{"AccessKeyId": "{AWS_KEY}"}}', AWS_KEY),
        ("aws-session-key-repr", repr({"AccessKeyId": AWS_KEY2}), AWS_KEY2),
        ("aws-secret-kv", f"aws_secret_access_key={SECRET_40}", SECRET_40),
        ("sts-token-json", f'{{"SessionToken": "{STS_TOKEN}"}}', STS_TOKEN),
        ("sts-token-url", f"https://sts/?X-Amz-Security-Token={STS_TOKEN}&X=1", STS_TOKEN),
        ("authorization-header", f"Authorization: Bearer {STS_TOKEN}", STS_TOKEN),
        ("botocore-message", f"botocore error SecretAccessKey={SECRET_40}", SECRET_40),
        ("traceback-secret", f"Traceback\nRuntimeError: session_token={STS_TOKEN}", STS_TOKEN),
        (
            "anthropic-key",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
        ),
    ],
)
def test_a_secrets_never_survive_runlog_or_crash_redaction(
    label: str, text: str, needle: str
) -> None:
    """Secrets in common log shapes are removed by both redactors."""
    assert label
    assert needle not in redact_secrets(text)
    assert needle not in Redactor().redact(text)


# ---------------------------------------------------------------------------
# B. No false positives that destroy debugging value
# ---------------------------------------------------------------------------


def test_b_debugging_identifiers_keep_meaning_after_redaction() -> None:
    """Benign debugging values remain useful and AWS-managed ARNs keep policy names."""
    text = (
        "drystone/facts/iam/admin.py drystone.facts.iam.admin "
        "iam_role_public 2026-01-02T03:04:05Z "
        "0123456789abcdef0123456789abcdef "
        "550e8400-e29b-41d4-a716-446655440000 eu-west-1 "
        "arn:aws:iam::aws:policy/SecurityAudit"
    )
    redacted = Redactor().redact(text)
    for expected in text.split():
        assert expected in redacted


# ---------------------------------------------------------------------------
# C. Account ids / ARNs
# ---------------------------------------------------------------------------


def test_c_accounts_are_stable_distinct_and_resource_types_remain_visible() -> None:
    """Accounts get stable placeholders and ARN resource kinds are retained."""
    redacted = Redactor().redact(
        f"acct {ACCOUNT} arn:aws:iam::{ACCOUNT}:role/Admin "
        f"arn:aws:iam::{ACCOUNT2}:user/bob arn:aws:iam::{ACCOUNT}:policy/Power "
        f"bucket client-{ACCOUNT}-logs"
    )
    assert ACCOUNT not in redacted and ACCOUNT2 not in redacted
    assert redacted.count("<ACCOUNT_1>") == 4
    assert redacted.count("<ACCOUNT_2>") == 1
    assert "arn:aws:iam::<ACCOUNT_1>:role/<ROLE_1>" in redacted
    assert "arn:aws:iam::<ACCOUNT_2>:user/<USER_1>" in redacted
    assert "arn:aws:iam::<ACCOUNT_1>:policy/<POLICY_1>" in redacted
    assert "client-<ACCOUNT_1>-logs" in redacted


# ---------------------------------------------------------------------------
# D. Personal data
# ---------------------------------------------------------------------------


def test_d_personal_data_profiles_and_snapshots_are_redacted(tmp_path: Path) -> None:
    """PII, local paths, profiles, and snapshot names do not remain in reports."""
    redacted = Redactor(snapshot_paths=[tmp_path / SNAPSHOT], profiles=[PROFILE]).redact(
        f"{EMAIL} {IPV4} {IPV6} {HOST} {HOME_POSIX} {HOME_LOWER} {HOME_HOME_UPPER} "
        f"{HOME_WIN} {HOME_WIN_LOWER} --profile {PROFILE} --profile={PROFILE} "
        f"AWS_PROFILE={PROFILE} {SNAPSHOT}"
    )
    for original in [
        EMAIL,
        IPV4,
        IPV6,
        HOST,
        "/Users/alice",
        "/users/Bob",
        "/HOME/alice",
        r"C:\Users\alice",
        "c:/users/Bob",
        PROFILE,
        SNAPSHOT,
    ]:
        assert original not in redacted
    assert "~" not in redacted
    assert "<PATH_" in redacted
    assert "<PROFILE_1>" in redacted
    assert "<SNAPSHOT_1>" in redacted


def test_redactor_redacts_lowercase_windows_home_paths_with_forward_slashes() -> None:
    """Known REV-P fix: lowercase drive/users and forward slashes redact to home."""
    assert redact_for_sharing("c:/users/Bob/y d:/users/alice/z") == "<PATH_1> <PATH_2>"


def test_redactor_redacts_case_insensitive_posix_home_paths() -> None:
    """Known REV-P fix: POSIX home markers redact regardless of case."""
    assert redact_for_sharing("/users/Bob/y /HOME/alice/z") == "<PATH_1> <PATH_2>"


# ---------------------------------------------------------------------------
# E. Gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "leak",
    [
        AWS_KEY,
        SECRET_40,
        f"token={STS_TOKEN}",
        f"arn:aws:iam::{ACCOUNT}:role/Admin",
        ACCOUNT,
        EMAIL,
        IPV4,
        IPV6,
        HOME_POSIX,
        HOME_LOWER,
        HOME_HOME_UPPER,
        HOME_WIN,
        HOME_WIN_LOWER,
        "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
    ],
)
def test_e_gate_blocks_raw_leak_classes(leak: str) -> None:
    """The final gate blocks raw sensitive classes that bypass earlier redaction."""
    with pytest.raises(PrivacyLeakError):
        privacy_gate(leak)


@pytest.mark.parametrize(
    "text",
    [
        f"{AWS_KEY} {SECRET_40} token={STS_TOKEN}",
        f"{ACCOUNT} arn:aws:iam::{ACCOUNT}:role/Admin arn:aws:s3:::client-{ACCOUNT}-logs",
        f"{EMAIL} {IPV4} {IPV6} {HOST} {HOME_POSIX} {HOME_WIN} --profile {PROFILE}",
    ],
)
def test_e_redacted_outputs_pass_privacy_gate(text: str) -> None:
    """Outputs from cases A/C/D are acceptable for external use."""
    privacy_gate(Redactor(profiles=[PROFILE]).redact(text))


# ---------------------------------------------------------------------------
# F. Crash flow end-to-end
# ---------------------------------------------------------------------------


def test_f_crash_flow_redacts_bundle_and_blocks_leaky_ai_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Crash flow redacts local artifacts, preserves private permissions, and gates AI text."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", TtyStringIO("y\n\n"))
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())

    class FakeBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            assert "UNTRUSTED CRASH BUNDLE DATA" in prompt
            return f"<tool_call>do thing</tool_call> raw {ACCOUNT}"

    monkeypatch.setattr(flow, "get_backend", lambda config: FakeBackend())
    with RunLog(
        command="collect", args=["collect", "--profile", PROFILE], directory=tmp_path / "logs"
    ) as runlog:
        runlog.run_start(version="0.1.0", git_commit=None)
        runlog.event(
            "leaky",
            message=f"{AWS_KEY} {SECRET_40} {EMAIL} {IPV4} {HOME_POSIX} {HOST}",
        )
        exc = RuntimeError(
            f"boom {ACCOUNT} arn:aws:iam::{ACCOUNT}:role/Admin {EMAIL} {IPV4} "
            f"{IPV6} {HOST} {HOME_POSIX} {HOME_WIN} --profile {PROFILE} {AWS_KEY}"
        )
        ctx = CrashContext(
            exception=exc,
            runlog=runlog,
            command="collect",
            args=["collect", "--profile", PROFILE, SNAPSHOT],
            bundle_dir=tmp_path / "crash" / "run-1",
        )
        result = flow.handle_crash(ctx, out=TtyStringIO(), err=TtyStringIO())

    assert oct(stat.S_IMODE(result.bundle_dir.stat().st_mode)) == "0o700"
    bundle_path = result.bundle_dir / "bundle.json"
    report_path = result.bundle_dir / "report.md"
    assert oct(stat.S_IMODE(bundle_path.stat().st_mode)) == "0o600"
    assert oct(stat.S_IMODE(report_path.stat().st_mode)) == "0o600"
    combined = bundle_path.read_text() + report_path.read_text()
    for original in [
        ACCOUNT,
        EMAIL,
        IPV4,
        IPV6,
        HOST,
        HOME_POSIX,
        r"C:\Users\alice",
        PROFILE,
        AWS_KEY,
    ]:
        assert original not in combined
    # R2-B6: the diagnosis is redacted before it is gated, so a raw account id no longer
    # discards the whole analysis. It is appended inside the code fence, neutralised.
    ai_report = report_path.read_text()
    assert "AI-generated, unverified diagnosis" in ai_report
    assert ACCOUNT not in ai_report.split("## AI-generated, unverified diagnosis")[-1]
    assert "<ACCOUNT_1>" in ai_report.split("## AI-generated, unverified diagnosis")[-1]
    assert "<tool_call>" in ai_report.split("## AI-generated, unverified diagnosis")[-1]


def test_f_non_tty_does_not_prompt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-interactive crash flow writes local files without prompting."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        exc = RuntimeError("boom")
        ctx = CrashContext(exc, runlog, "collect", ["collect"], tmp_path / "crash" / "run-2")
        out = io.StringIO()
        flow.handle_crash(ctx, out=out, err=io.StringIO())
    assert "[y/N]" not in out.getvalue()


# ---------------------------------------------------------------------------
# G. Classification
# ---------------------------------------------------------------------------


def test_g_user_actionable_errors_are_expected() -> None:
    """User and AWS credential/authorization failures do not trigger crash reporting."""
    botocore = pytest.importorskip("botocore.exceptions")
    cases: list[BaseException] = [
        UserError("bad args"),
        KeyboardInterrupt(),
        botocore.NoCredentialsError(),
        botocore.ClientError({"Error": {"Code": "ExpiredToken"}}, "sts"),
        botocore.ClientError({"Error": {"Code": "AccessDenied"}}, "iam"),
    ]
    assert all(is_expected_error(exc) for exc in cases)


def test_g_internal_bugs_are_unexpected() -> None:
    """Programming and validation failures still enter crash reporting."""

    class Model(BaseModel):
        value: int

    with pytest.raises(ValidationError) as validation_error:
        Model(value="not-int")
    cases: list[BaseException] = [
        validation_error.value,
        JSONDecodeError("bad json", "{", 0),
        KeyError("x"),
        AttributeError("x"),
        TypeError("x"),
        ZeroDivisionError("x"),
        RecursionError("x"),
    ]
    assert all(not is_expected_error(exc) for exc in cases)


# ---------------------------------------------------------------------------
# H. C4 - untrusted text neutralisation
# ---------------------------------------------------------------------------
"""C4: attacker-controlled crash text is neutralised before terminal/GitHub rendering."""


def _has_forbidden_control(text: str) -> bool:
    return any(
        (ord(ch) < 0x20 and ch not in {"\n", "\t"}) or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F
        for ch in text
    )


def _outside_fences(markdown: str, needle: str) -> bool:
    active_fence = ""
    for line in markdown.splitlines():
        backticks = len(line) - len(line.lstrip("`"))
        if active_fence:
            if line == active_fence:
                active_fence = ""
            continue
        if backticks >= 3:
            active_fence = "`" * backticks
            continue
        if needle in line:
            return True
    return False


def test_h_neutralize_untrusted_strips_controls_but_keeps_newline_and_tab() -> None:
    """Only newline and tab survive from C0/C1 controls."""
    from drystone.crash.redact import neutralize_untrusted

    assert neutralize_untrusted("a\n\tb\x1b\rc\x07d\x00e\x7ff\x85g") == "a\n\tbcdefg"


def test_h_fenced_block_uses_longer_backtick_fence() -> None:
    """Fence length adapts to embedded backtick runs."""
    from drystone.crash.redact import fenced_block

    benign = fenced_block("hello", "text")
    assert benign == "```text\nhello\n```\n"

    hostile = fenced_block("before ```` after", "json")
    lines = hostile.splitlines()
    assert lines[0] == "`````json"
    assert lines[-1] == "`````"


def test_h_bundle_outputs_strip_ansi_osc_and_c1_controls(tmp_path: Path) -> None:
    """Written report and bundle contain no terminal control bytes from exception text."""
    from drystone.crash.bundle import write_crash_bundle

    message = "boom \x1b[31mred\x1b]8;;https://evil.example\x07link\x1b]8;;\x07\r\x00\x7f\x85"
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        ctx_dir = tmp_path / "crash" / "ansi"
        bundle = write_crash_bundle(
            RuntimeError(message),
            runlog=runlog,
            command="collect",
            args=["collect"],
            bundle_dir=ctx_dir,
        )

    report_text = bundle.report_path.read_text(encoding="utf-8")
    bundle_text = bundle.bundle_path.read_text(encoding="utf-8")
    assert "\x1b" not in report_text + bundle_text
    assert not _has_forbidden_control(report_text)
    assert not _has_forbidden_control(bundle_text)


def test_h_traceback_fence_contains_injected_markdown(tmp_path: Path) -> None:
    """Backticks in exception text cannot close the traceback fence."""
    from drystone.crash.bundle import write_crash_bundle

    injected = "```\n![track](https://evil.example/pixel) [click](https://evil.example) @ops"
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        bundle = write_crash_bundle(
            RuntimeError(injected),
            runlog=runlog,
            command="collect",
            args=["collect"],
            bundle_dir=tmp_path / "crash" / "fence",
        )

    report = bundle.report_path.read_text(encoding="utf-8")
    traceback_start = report.index("## Traceback")
    lines = report[traceback_start:].splitlines()
    fence_line = next(line for line in lines if line.startswith("```") and line.endswith("text"))
    fence = fence_line.removesuffix("text")
    opening_pos = report.index(fence_line, traceback_start)
    closing_pos = report.index("\n" + fence + "\n", opening_pos + len(fence_line))
    assert len(fence) > 3
    assert report.index("![track]") < closing_pos
    assert not _outside_fences(report, "![track]")


def test_h_ai_diagnosis_is_fenced_not_quoted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AI markdown is kept inside an untrusted code fence end-to-end."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", TtyStringIO("y\n\n"))
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())

    class FakeBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            assert "UNTRUSTED CRASH BUNDLE DATA" in prompt
            return "![track](https://evil.example/pixel) [click](https://evil.example) @ops"

    monkeypatch.setattr(flow, "get_backend", lambda config: FakeBackend())
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        ctx = CrashContext(
            RuntimeError("boom"),
            runlog,
            "collect",
            ["collect"],
            tmp_path / "crash" / "ai",
        )
        result = flow.handle_crash(ctx, out=TtyStringIO(), err=TtyStringIO())

    report = result.report_path.read_text(encoding="utf-8")
    assert "## AI-generated, unverified diagnosis" in report
    assert "AI-generated, unverified. Treat as untrusted text." in report
    assert "> ![track]" not in report
    assert not _outside_fences(report, "![track]")


# ---------------------------------------------------------------------------
# I. C6 - abbreviated profile flags
# ---------------------------------------------------------------------------
"""C6: argparse-compatible --profile abbreviations are detected and redacted."""


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["collect", "--pr", "mycorp-prod"], ["mycorp-prod"]),
        (["collect", "--pro", "mycorp-prod"], ["mycorp-prod"]),
        (["collect", "--prof", "mycorp-prod"], ["mycorp-prod"]),
        (["collect", "--profi", "mycorp-prod"], ["mycorp-prod"]),
        (["collect", "--profil", "mycorp-prod"], ["mycorp-prod"]),
        (["collect", "--pro=x"], ["x"]),
        (["collect", "--profil=x"], ["x"]),
        (["collect", "--profile", "x"], ["x"]),
        (["collect", "--profile=x"], ["x"]),
        (["collect", "--project", "foo"], []),
        (["collect", "--prompt", "foo"], []),
    ],
)
def test_i_profiles_from_accepts_profile_abbreviations_only(
    args: list[str], expected: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only --profile and argparse-compatible abbreviations capture profile values."""
    from drystone.crash.metadata import profiles_from

    monkeypatch.delenv("AWS_PROFILE", raising=False)
    assert profiles_from(args) == expected


@pytest.mark.parametrize("flag", ["--pr", "--pro", "--prof", "--profil", "--pro=", "--profil="])
def test_i_redactor_redacts_profile_abbreviations(flag: str) -> None:
    """Profile abbreviations use the same stable placeholder as --profile."""
    separator = "" if flag.endswith("=") else " "
    redacted = redact_for_sharing(f"collect {flag}{separator}mycorp-prod")
    assert "mycorp-prod" not in redacted
    assert "<PROFILE_1>" in redacted


def test_i_redactor_leaves_unrelated_project_flag_untouched() -> None:
    """Longer unrelated flags are not profile metadata."""
    assert redact_for_sharing("collect --project foo") == "collect --project foo"


# ---------------------------------------------------------------------------
# J. C5 - compressed IPv6 and false-positive gating
# ---------------------------------------------------------------------------
"""C5: compressed IPv6 literals are redacted/gated without time/ARN false positives."""


@pytest.mark.parametrize(
    ("text", "original"),
    [
        ("fe80::1", "fe80::1"),
        ("2600::1", "2600::1"),
        ("2001:db8::/32", "2001:db8::/32"),
        ("cidr 2001:db8:: x", "2001:db8::"),
        ("::1", "::1"),
        ("a::b", "a::b"),
        ("::ffff:1.2.3.4", "::ffff:1.2.3.4"),
        ("FE80::1", "FE80::1"),
        ("peer fe80::1%eth0 down", "fe80::1%eth0"),
        ("0a:1b:2c:3d:4e:5f", "0a:1b:2c:3d:4e:5f"),
    ],
)
def test_j_compressed_ipv6_and_macs_are_redacted(text: str, original: str) -> None:
    """Compressed IPv6 forms, scoped literals, CIDRs, and MACs get IP placeholders."""
    redacted = Redactor().redact(text)
    assert original not in redacted
    assert re.search(r"<IP_\d+>", redacted)


@pytest.mark.parametrize(
    "text",
    [
        "duration 12:34:56",
        "2026-01-02T03:04:05Z",
        "0123456789abcdef0123456789abcdef",
        "drystone.facts.iam.admin",
        "arn:aws:iam::aws:policy/SecurityAudit",
    ],
)
def test_j_false_positive_values_are_preserved_untouched(text: str) -> None:
    """Times, run ids, dotted module names, and AWS-managed ARNs are not IP literals."""
    assert Redactor().redact(text) == text


def test_j_account_arn_placeholders_do_not_get_ipv6_redacted() -> None:
    """ARN placeholder output keeps iam double-colon structure intact."""
    redacted = Redactor().redact("arn:aws:iam::123456789012:role/Admin")
    assert redacted == "arn:aws:iam::<ACCOUNT_1>:role/<ROLE_1>"


def test_j_sentence_final_period_survives_ipv6_redaction() -> None:
    """Trailing punctuation outside the IPv6 literal is preserved."""
    redacted = Redactor().redact("peer fe80::1 down.")
    assert redacted == "peer <IP_1> down."


@pytest.mark.parametrize(
    "text",
    [
        "fe80::1",
        "2600::1",
        "2001:db8::/32",
        "cidr 2001:db8:: x",
        "0a:1b:2c:3d:4e:5f",
        "203.0.113.10",
    ],
)
def test_j_gate_blocks_raw_ip_literals(text: str) -> None:
    """The final gate blocks raw IPv4, compressed IPv6, CIDRs, and MACs."""
    with pytest.raises(PrivacyLeakError):
        privacy_gate(text)


@pytest.mark.parametrize(
    "text",
    [
        "duration 12:34:56",
        "2026-01-02T03:04:05Z",
        "0123456789abcdef0123456789abcdef",
        "arn:aws:iam::aws:policy/SecurityAudit",
    ],
)
def test_j_gate_accepts_harmless_colon_text(text: str) -> None:
    """Colon-bearing text that is not an IP literal is not a privacy leak."""
    privacy_gate(text)


@pytest.mark.parametrize(
    "text",
    [
        "fe80::1",
        "2600::1",
        "2001:db8::/32",
        "cidr 2001:db8:: x",
        "0a:1b:2c:3d:4e:5f",
        "peer fe80::1%eth0 down",
        "::ffff:1.2.3.4",
    ],
)
def test_j_gate_accepts_redacted_ip_outputs(text: str) -> None:
    """Redacted IP output passes the final privacy gate."""
    privacy_gate(Redactor().redact(text))


# ---------------------------------------------------------------------------
# K. C8 - path privacy
# ---------------------------------------------------------------------------
"""C8: user names with spaces and external absolute paths are redacted before sharing."""


@pytest.mark.parametrize(
    ("raw", "redacted"),
    [
        ("/Users/John Smith/x", "<PATH_1>"),
        ("/home/Maria Jose/foo", "<PATH_1>"),
        (r"C:\Users\John Smith\x", "<PATH_1>"),
        ("c:/users/John Smith/y", "<PATH_1>"),
    ],
)
def test_k_home_paths_with_spaces_are_redacted_and_gated(raw: str, redacted: str) -> None:
    """Home path user components may contain spaces up to the next separator."""
    assert Redactor().redact(raw) == redacted
    with pytest.raises(PrivacyLeakError):
        privacy_gate(raw)
    privacy_gate(redacted)


def test_k_posix_home_redaction_does_not_consume_prose_after_username() -> None:
    """A bare home directory collapses to ~ and the prose after it survives untouched."""
    assert Redactor().redact("in /Users/shared we found nothing") == "in ~ we found nothing"


@pytest.mark.parametrize(
    "raw",
    [
        "/Volumes/Audits/AcmeBank-PCI/snap/evidence.json",
        "/mnt/acme/snap/x.json",
        "/srv/Acme/y",
        r"D:\Clients\Acme\report.md",
    ],
)
def test_k_external_absolute_paths_are_placeholdered_and_gated(raw: str) -> None:
    """External absolute paths lose client segments and raw forms are blocked."""
    redacted = Redactor().redact(raw)
    assert re.fullmatch(r"<PATH_\d+>", redacted)
    assert "Acme" not in redacted and "acme" not in redacted and "AcmeBank" not in redacted
    with pytest.raises(PrivacyLeakError, match="absolute-path"):
        privacy_gate(raw)
    privacy_gate(redacted)


def test_k_drystone_artifact_absolute_path_keeps_only_basename() -> None:
    """Known Drystone artifact basenames remain useful after placeholdering."""
    redacted = Redactor().redact("/Volumes/Audits/AcmeBank-PCI/report.md")
    assert re.fullmatch(r"<PATH_\d+>", redacted)
    assert "AcmeBank" not in redacted
    privacy_gate(redacted)


def test_k_traceback_absolute_paths_keep_runtime_useful_tails() -> None:
    """Package, site-packages, and stdlib paths keep relative debugging tails."""
    import sysconfig

    import drystone

    redactor = Redactor()
    drystone_root = Path(drystone.__file__).resolve().parent
    drystone_path = drystone_root / "crash" / "bundle.py"
    site_path = Path("/opt/venv/lib/python3.13/site-packages/pkg/mod.py")
    stdlib_root = Path(sysconfig.get_paths()["stdlib"]).resolve()
    stdlib_path = stdlib_root / "json" / "decoder.py"

    assert redactor.redact(str(drystone_path)) == "<PATH>/drystone/crash/bundle.py"
    assert redactor.redact(str(site_path)) == "<PATH>/site-packages/pkg/mod.py"
    assert redactor.redact(str(stdlib_path)) == "<stdlib>/json/decoder.py"
    useful_paths = " ".join(
        (
            "<PATH>/drystone/crash/bundle.py",
            "<stdlib>/json/decoder.py",
            "<PATH>/site-packages/pkg/mod.py",
        )
    )
    privacy_gate(useful_paths)


def test_k_absolute_path_redaction_is_idempotent_and_stable() -> None:
    """A Redactor reuses placeholders and does not re-redact its own output."""
    redactor = Redactor()
    text = "/mnt/client/snap/x.json /mnt/client/snap/x.json /srv/other/y"
    once = redactor.redact(text)
    assert once == "<PATH_1> <PATH_1> <PATH_2>"
    assert redactor.redact(once) == once
    privacy_gate(once)


def test_k_urls_and_relative_paths_are_not_absolute_path_candidates() -> None:
    """URL paths are not filesystem paths, relative tails stay, and URL hosts still redact."""
    text = "https://example.com/Volumes/Audits/x drystone/facts/iam/admin.py"
    redacted = Redactor().redact(text)
    assert "<PATH_" not in redacted
    assert "/Volumes/Audits/x" in redacted
    assert "drystone/facts/iam/admin.py" in redacted
    assert "example.com" not in redacted
    assert Redactor().redact("drystone/facts/iam/admin.py") == "drystone/facts/iam/admin.py"


@pytest.mark.parametrize(
    "text",
    [
        "--snapshot=/Volumes/Audits/AcmeBank-PCI/snap/evidence",
        "dirs: /Volumes/Audits/AcmeBank-PCI/snap,/tmp/acme/other",
        'open("/Volumes/Audits/AcmeBank-PCI/x.json")',
    ],
)
def test_k_absolute_paths_behind_flags_punctuation_and_quotes_are_redacted(text: str) -> None:
    """Client path segments leak through =, commas and quotes, so they must be placeholders."""
    redacted = Redactor().redact(text)
    assert "AcmeBank" not in redacted
    assert "<PATH_1>" in redacted
    privacy_gate(redacted)


# ---------------------------------------------------------------------------
# L. C8 - interactive crash consent order and prompt interrupts
# ---------------------------------------------------------------------------
"""C8: redacted crash reports are shown before consent, and prompt interrupts mean no."""


def _l_crash_context(tmp_path: Path, suffix: str) -> CrashContext:
    with RunLog(
        command="collect", args=["collect"], directory=tmp_path / f"logs-{suffix}"
    ) as runlog:
        runlog.run_start(version="0.1.0", git_commit=None)
        exc = RuntimeError(f"boom {suffix}")
        runlog.exception(exc)
        return CrashContext(exc, runlog, "collect", ["collect"], tmp_path / "crash" / suffix)


def test_l_interactive_prints_report_before_ai_consent_and_github_after_ai(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The user sees the exact redacted report before any external-analysis prompt."""
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", TtyStringIO("y\n\n"))
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())

    class FakeBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            assert "# Shared crash report" in prompt
            return "likely caused by test_l"

    monkeypatch.setattr(flow, "get_backend", lambda config: FakeBackend())
    out = TtyStringIO()

    flow.handle_crash(_l_crash_context(tmp_path, "order"), out=out, err=TtyStringIO())

    text = out.getvalue()
    assert text.count("# Crash bundle") == 1
    assert text.index("# Crash bundle") < text.index("Analyse the crash with AI? [y/N]")
    assert text.index("```text") < text.index("Analyse the crash with AI? [y/N]")
    assert text.index("AI-generated, unverified diagnosis added") < text.index(
        "Open a GitHub issue with this report? [y/N]"
    )


def test_l_keyboard_interrupt_at_prompt_defaults_no_without_ai(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl-C while answering a crash prompt is treated as No, not as a new crash."""
    monkeypatch.delenv("CI", raising=False)

    class InterruptingStdin(TtyStringIO):
        def readline(self, *args: object, **kwargs: object) -> str:
            raise KeyboardInterrupt

    class ForbiddenBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            raise AssertionError("AI backend must not be called")

    monkeypatch.setattr(sys, "stdin", InterruptingStdin())
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())
    monkeypatch.setattr(flow, "get_backend", lambda config: ForbiddenBackend())
    out = TtyStringIO()

    result = flow.handle_crash(_l_crash_context(tmp_path, "interrupt"), out=out, err=TtyStringIO())

    assert result.ai_used is False
    assert out.getvalue().endswith("Analyse the crash with AI? [y/N] \n")


def test_l_eof_at_prompt_defaults_no_without_ai(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EOF while answering a crash prompt is treated as No."""
    monkeypatch.delenv("CI", raising=False)

    class EofStdin(TtyStringIO):
        def readline(self, *args: object, **kwargs: object) -> str:
            raise EOFError

    class ForbiddenBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            raise AssertionError("AI backend must not be called")

    monkeypatch.setattr(sys, "stdin", EofStdin())
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())
    monkeypatch.setattr(flow, "get_backend", lambda config: ForbiddenBackend())
    out = TtyStringIO()

    result = flow.handle_crash(_l_crash_context(tmp_path, "eof"), out=out, err=TtyStringIO())

    assert result.ai_used is False
    assert out.getvalue().endswith("Analyse the crash with AI? [y/N] \n")


def test_l_non_interactive_output_still_has_no_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-interactive crash flow remains prompt-free."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    out = io.StringIO()

    flow.handle_crash(_l_crash_context(tmp_path, "noninteractive"), out=out, err=io.StringIO())

    assert "[y/N]" not in out.getvalue()


def test_l_yes_to_github_consults_gate_and_opens_issue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A yes answer to the GitHub prompt still follows the gated issue path."""
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", TtyStringIO("\ny\n"))
    gate_inputs: list[str] = []
    opened: list[Path] = []

    def fake_gate(text: str) -> None:
        gate_inputs.append(text)

    def fake_open_issue(*, title: str, report_path: Path, out: TextIO) -> bool:
        assert title.startswith("crash: RuntimeError")
        opened.append(report_path)
        return True

    monkeypatch.setattr(flow, "privacy_gate", fake_gate)
    monkeypatch.setattr(flow, "open_issue", fake_open_issue)
    out = TtyStringIO()

    result = flow.handle_crash(_l_crash_context(tmp_path, "github"), out=out, err=TtyStringIO())

    assert "Open a GitHub issue with this report? [y/N]" in out.getvalue()
    assert result.issue_opened is True
    assert opened == [result.bundle_dir / "shared-report.md"]
    assert gate_inputs == [(result.bundle_dir / "shared-report.md").read_text(encoding="utf-8")]


# ---------------------------------------------------------------------------
# M. R2-B5 - Trojan Source characters survive neutralisation
# ---------------------------------------------------------------------------
"""R2-B5: zero-width and bidirectional formatting characters must not survive."""


@pytest.mark.parametrize(
    "text",
    [
        "\u200ba\u200bb\u200cc\u200cd\u200fe",
        "\u202astart\u202b\u202c\u202d\u202eend",
        "\u2060a\u2061b\u2062c\u2063d\u2064e",
        "\u2066https://safe.example\u2067x\u2068y\u2069",
        "\ufeff# Crash bundle",
        "de\u202e\u2066it.exe\u2069\u2069",
    ],
)
def test_m_neutralize_untrusted_strips_zero_width_and_bidi(text: str) -> None:
    """Strip invisible direction overrides so the terminal renders exactly what we wrote."""
    cleaned = neutralize_untrusted(text)
    assert cleaned == "".join(
        ch
        for ch in text
        if not (
            0x200B <= ord(ch) <= 0x200F
            or 0x202A <= ord(ch) <= 0x202E
            or 0x2060 <= ord(ch) <= 0x2064
            or 0x2066 <= ord(ch) <= 0x2069
            or ord(ch) == 0xFEFF
        )
    )
    assert all(
        not (
            0x200B <= ord(ch) <= 0x200F
            or 0x202A <= ord(ch) <= 0x202E
            or 0x2060 <= ord(ch) <= 0x2064
            or 0x2066 <= ord(ch) <= 0x2069
            or ord(ch) == 0xFEFF
        )
        for ch in cleaned
    )


def test_m_exception_message_with_bidi_controls_is_clean_in_report(
    tmp_path: Path,
) -> None:
    """Written reports carry no invisible direction controls from attacker text."""
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        bundle = write_crash_bundle(
            RuntimeError("open \u202e\u2066/tmp/acme\u2069\u2069 failed \u200b\ufeff"),
            runlog=runlog,
            command="collect",
            args=["collect"],
            bundle_dir=tmp_path / "crash" / "bidi",
        )
    text = bundle.report_path.read_text(encoding="utf-8") + bundle.bundle_path.read_text()
    for ch in text:
        assert not (
            0x200B <= ord(ch) <= 0x200F
            or 0x202A <= ord(ch) <= 0x202E
            or 0x2060 <= ord(ch) <= 0x2064
            or 0x2066 <= ord(ch) <= 0x2069
            or ord(ch) == 0xFEFF
        )


# ---------------------------------------------------------------------------
# N. R2-B4 - bare profile abbreviation leaks
# ---------------------------------------------------------------------------
"""R2-B4: bare --p profile abbreviations must match argparse and redact values."""


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["collect", "--p", "client-acme"], ["client-acme"]),
        (["collect", "--p=client-acme"], ["client-acme"]),
        (["collect", "--project", "foo"], []),
        (["collect", "--prompt", "x"], []),
    ],
)
def test_n_profiles_from_accepts_bare_profile_prefix_only(
    args: list[str], expected: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shortest argparse-compatible --profile prefix is detected, but peers are ignored."""
    from drystone.crash.metadata import profiles_from

    monkeypatch.delenv("AWS_PROFILE", raising=False)
    assert profiles_from(args) == expected


@pytest.mark.parametrize(
    "text",
    [
        "collect --p client-acme",
        "collect --p=client-acme",
    ],
)
def test_n_redactor_redacts_bare_profile_prefix_value(text: str) -> None:
    """The bare --p prefix redacts only the profile value with the stable placeholder."""
    redacted = redact_for_sharing(text)
    assert "client-acme" not in redacted
    assert "<PROFILE_1>" in redacted


@pytest.mark.parametrize(
    "text",
    [
        "collect --project foo",
        "collect --prompt foo",
    ],
)
def test_n_redactor_leaves_unrelated_p_flags_untouched(text: str) -> None:
    """Unrelated --p* long flags are not profile metadata."""
    assert redact_for_sharing(text) == text


# ---------------------------------------------------------------------------
# O. R2-B3 - bare colons and slices are not IPv6 literals
# ---------------------------------------------------------------------------
"""R2-B3: IPv6 detection must not consume ARN empty fields or Python slices."""


def test_o_s3_arn_empty_fields_keep_shape_and_pass_gate() -> None:
    """S3 ARN triple colons are preserved while the resource is redacted."""
    redacted = Redactor().redact("arn:aws:s3:::bucket-name/key")

    assert redacted.startswith("arn:aws:s3:::")
    assert "arn:aws:s3:::" in redacted
    assert redacted == "arn:aws:s3:::<RESOURCE_1>"
    privacy_gate(redacted)


def test_o_already_redacted_s3_arn_is_stable() -> None:
    """An already-redacted S3 ARN must not be reinterpreted as IPv6."""
    redactor = Redactor()
    once = redactor.redact("arn:aws:s3:::bucket-name/key")

    assert redactor.redact(once) == once


def test_o_iam_account_and_role_redaction_does_not_regress() -> None:
    """IAM ARNs still redact account ids and role names with the section J shape."""
    assert (
        Redactor().redact("arn:aws:iam::123456789012:role/Admin")
        == "arn:aws:iam::<ACCOUNT_1>:role/<ROLE_1>"
    )


@pytest.mark.parametrize("text", ["x[1::2]", "rows[10::20]"])
def test_o_python_slice_syntax_is_preserved(text: str) -> None:
    """Numeric start/step slices are not IPv6 addresses."""
    assert Redactor().redact(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "fe80::1",
        "2600::1",
        "peer ::1 down",
        "http://[::1]:8080",
        "2001:db8::/32",
        "[fe80::1]",
    ],
)
def test_o_real_compressed_ipv6_literals_are_still_redacted(text: str) -> None:
    """Compressed IPv6 forms still produce IP placeholders."""
    redacted = Redactor().redact(text)

    assert "<IP_1>" in redacted
    assert "::1" not in redacted
    assert "fe80::1" not in redacted
    assert "2600::1" not in redacted
    assert "2001:db8::" not in redacted


@pytest.mark.parametrize("text", ["::", "arn:aws:s3:::x/y", "list[::]"])
def test_o_privacy_gate_allows_bare_colon_runs_and_slice_colons(text: str) -> None:
    """Bare colon runs are not IP leaks."""
    privacy_gate(text)


def test_o_privacy_gate_still_blocks_raw_compressed_ipv6() -> None:
    """The shared detector still rejects a real raw compressed IPv6 address."""
    with pytest.raises(PrivacyLeakError):
        privacy_gate("fe80::1")


# ---------------------------------------------------------------------------
# P. R2-B1 - deterministic absolute path scanner closes path privacy leaks
# ---------------------------------------------------------------------------
"""R2-B1: absolute path redaction uses one scanner and never leaks client segments."""


@pytest.mark.parametrize(
    "raw",
    [
        r"D:\\Clients\\Acme\\snap",
        r"\\server\\share\\Acme",
        r"\\server\share\Acme",
        "file:///Volumes/Acme/x",
        "dir:/Volumes/Acme/x",
        "/Volumes/Acme Corp/Audit/x.json",
        "/Users/bob/Clients/Acme/.venv/lib/python3.12/site-packages/boto3/session.py",
        "/Users/bob/Clients/Acme/snaps/prod",
    ],
)
def test_p_pathred_escape_components_are_removed(raw: str) -> None:
    """Known pathred escapes are redacted without preserving private components."""
    redacted = Redactor().redact(raw)
    for leaked in ("Acme", "Clients", "Corp", "Audit", "server", "share", "bob"):
        assert leaked not in redacted
    privacy_gate(redacted)


def test_p_pathred_does_not_cross_newlines() -> None:
    """Path scanning stops at line boundaries and preserves traceback lines."""
    raw = "PermissionError: '/home/alice'\nDuring handling File \"/usr/lib/x.py\""
    redacted = Redactor().redact(raw)
    assert "alice" not in redacted
    assert "\n" in redacted
    first, second = redacted.splitlines()
    assert first.startswith("PermissionError: '")
    assert second.startswith('During handling File "')
    assert "~/usr/lib" not in redacted
    privacy_gate(redacted)


def test_p_pathred_separate_paths_do_not_merge_across_space() -> None:
    """Two absolute paths separated by a space stay two separate replacements."""
    redacted = Redactor().redact("copy /Users/bob /tmp/x")
    assert redacted == "copy ~ <PATH_1>"
    assert "bob" not in redacted
    assert "/tmp/x" not in redacted
    assert Redactor().redact(redacted) == redacted
    privacy_gate(redacted)


def test_p_traceback_usefulness_keeps_allowlisted_tails() -> None:
    """Useful runtime tails survive while private prefixes are removed."""
    import sysconfig

    stdlib_root = Path(sysconfig.get_paths()["stdlib"]).resolve()
    stdlib_path = stdlib_root / "json" / "decoder.py"
    site_path = Path("/Users/bob/Clients/Acme/.venv/lib/python3.12/site-packages/boto3/session.py")
    drystone_path = Path("/private/client/drystone/crash/redact.py")
    raw = (
        f'File "{site_path}", line 10, in check\n'
        f'File "{drystone_path}", line 10, in check\n'
        f'File "{stdlib_path}", line 10, in check'
    )
    redacted = Redactor().redact(raw)
    assert '<PATH>/site-packages/boto3/session.py", line 10, in check' in redacted
    assert '<PATH>/drystone/crash/redact.py", line 10, in check' in redacted
    assert '<stdlib>/json/decoder.py", line 10, in check' in redacted
    assert "Acme" not in redacted and "bob" not in redacted and "client" not in redacted
    privacy_gate(redacted)


def test_p_path_redaction_is_idempotent_and_numbering_is_stable() -> None:
    """Placeholder and allowlisted outputs are stable when redacted again."""
    redactor = Redactor()
    text = (
        "/secret/client/a /secret/client/a /other/client/b "
        "<PATH> <PATH>/site-packages/pkg.py <PATH>/drystone/crash/redact.py "
        "<stdlib>/json/decoder.py <PATH_9>"
    )
    once = redactor.redact(text)
    assert once.startswith("<PATH_1> <PATH_1> <PATH_2> ")
    assert "<PATH> <PATH>/site-packages/pkg.py" in once
    assert "<PATH>/drystone/crash/redact.py" in once
    assert "<stdlib>/json/decoder.py" in once
    assert "<PATH_9>" in once
    assert redactor.redact(once) == once
    privacy_gate(once)


def test_p_urls_are_untouched_but_colon_preceded_paths_are_candidates() -> None:
    """URL path parts are not filesystem candidates, but dir:/... is."""
    url = "https://example.com/Volumes/Audits/x"
    assert Redactor().redact(url) == "https://<HOST_1>/Volumes/Audits/x"
    redacted = Redactor().redact("dir:/Volumes/Acme/x")
    assert re.fullmatch(r"dir:<PATH_1>", redacted)
    assert "Acme" not in redacted


def test_p_relative_paths_are_untouched() -> None:
    """Relative source paths remain useful."""
    assert Redactor().redact("drystone/facts/iam/admin.py") == "drystone/facts/iam/admin.py"


# ---------------------------------------------------------------------------
# Q. R2-B2 - the gate must not block text the redactor produced
# ---------------------------------------------------------------------------
"""R2-B2: a slash that follows a placeholder or a :// host is not a path start."""


@pytest.mark.parametrize(
    "text",
    [
        "~/snaps/<SNAPSHOT_1>/evidence/x.json",
        'File "<PATH>/site-packages/pydantic/type_adapter.py", line 410, in validate_python',
        "<PATH>/drystone/crash/redact.py",
        "<stdlib>/json/decoder.py",
        "arn:aws:iam::<ACCOUNT_1>:role/<ROLE_1>",
    ],
)
def test_q_gate_accepts_redactor_output(text: str) -> None:
    """Already-redacted output is safe to send and must pass the gate."""
    privacy_gate(text)


@pytest.mark.parametrize(
    "text",
    [
        "https://<HOST_1>/v1/items",
        "endpoint https://<HOST_1>:443/2023-11-29/metricdata",
        "https://<HOST_1>/2.14/v/int_parsing",
    ],
)
def test_q_gate_accepts_redacted_url_paths(text: str) -> None:
    """A slash right after a redacted host is not a path start."""
    privacy_gate(text)


@pytest.mark.parametrize(
    "text",
    [
        "~/snaps/prod-2026/evidence/x.json",
        "~/Clients/Acme/snaps/prod",
        "config at ~/config.json",
    ],
)
def test_q_gate_blocks_raw_home_relative_paths(text: str) -> None:
    """Raw home-relative paths are still private; only placeholder output is tolerated."""
    with pytest.raises(PrivacyLeakError, match="absolute-path"):
        privacy_gate(text)


def test_q_redacted_snapshot_relative_path_passes_gate() -> None:
    """A snapshot-relative path that the redactor produced is accepted end to end."""
    redacted = Redactor(snapshot_paths=[Path("/srv/acme/snaps/prod-2026")]).redact(
        "reading ~/snaps/prod-2026/evidence/x.json failed"
    )
    assert "prod-2026" not in redacted
    privacy_gate(redacted)


# ---------------------------------------------------------------------------
# R. R2-B6 - a diagnosis citing harmless system paths is kept, not discarded
# ---------------------------------------------------------------------------
"""R2-B6: AI text is redacted then gated without the absolute-path class."""


def _r_diagnosis_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, diagnosis: str
) -> tuple[object, io.StringIO]:
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", TtyStringIO("y\n\n"))
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())

    class FakeBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            assert "UNTRUSTED CRASH BUNDLE DATA" in prompt
            return diagnosis

    monkeypatch.setattr(flow, "get_backend", lambda config: FakeBackend())
    out = TtyStringIO()
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        ctx = CrashContext(
            RuntimeError("boom"), runlog, "collect", ["collect"], tmp_path / "crash" / "ai-diag"
        )
        result = flow.handle_crash(ctx, out=out, err=TtyStringIO())
    return result, out


def _r_appended_block(report_path: Path) -> str:
    text = report_path.read_text(encoding="utf-8")
    marker = "## AI-generated, unverified diagnosis"
    assert marker in text
    return text[text.index(marker) :]


def test_r_harmless_system_paths_do_not_discard_the_diagnosis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A diagnosis citing /etc or /usr/local is kept, with the paths redacted."""
    result, out = _r_diagnosis_run(
        tmp_path,
        monkeypatch,
        "Check /etc/ssl/certs and /usr/local/bin/aws for a TLS or CLI problem.",
    )
    block = _r_appended_block(result.report_path)
    assert "AI analysis skipped" not in out.getvalue()
    assert "/etc/ssl/certs" not in block
    assert "/usr/local/bin/aws" not in block
    assert "<PATH_1>" in block and "<PATH_2>" in block
    privacy_gate(block)


def test_r_diagnosis_secrets_are_still_neutralised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Relaxing the path class keeps every other privacy class active."""
    result, _ = _r_diagnosis_run(
        tmp_path, monkeypatch, f"acct {ACCOUNT} mail {EMAIL} key {AWS_KEY} ip {IPV4}"
    )
    block = _r_appended_block(result.report_path)
    for original in (ACCOUNT, EMAIL, AWS_KEY, IPV4):
        assert original not in block
    assert "<ACCOUNT_1>" in block
    assert "<EMAIL_1>" in block
    assert "[REDACTED]" in block
    assert "<IP_1>" in block


def test_r_report_is_gated_in_full_before_the_model_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The report keeps the full gate, and only the diagnosis relaxes the path class."""
    calls: list[dict[str, object]] = []
    real_gate = flow.privacy_gate

    def spy(text: str, **kwargs: object) -> None:
        calls.append(kwargs)
        real_gate(text, **kwargs)

    monkeypatch.setattr(flow, "privacy_gate", spy)
    _r_diagnosis_run(tmp_path, monkeypatch, "cause is in site-packages/botocore/client.py")
    assert calls == [{}, {"check_absolute_paths": False}]


def test_r_rejected_diagnosis_still_appends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A diagnosis the remaining gate classes reject is not appended."""
    seen = 0
    real_gate = flow.privacy_gate

    def strict(text: str, **kwargs: object) -> None:
        nonlocal seen
        seen += 1
        if seen > 1:
            raise PrivacyLeakError("privacy gate blocked outgoing text: secret")
        real_gate(text, **kwargs)

    monkeypatch.setattr(flow, "privacy_gate", strict)
    result, out = _r_diagnosis_run(tmp_path, monkeypatch, "benign looking diagnosis")
    assert "AI analysis skipped" in out.getvalue()
    assert "## AI-generated, unverified diagnosis" not in result.report_path.read_text()


def test_r_default_gate_still_blocks_raw_absolute_paths() -> None:
    """The new keyword defaults to True, so existing callers are unchanged."""
    with pytest.raises(PrivacyLeakError, match="absolute-path"):
        privacy_gate("open /etc/ssl/certs during TLS debugging")


# ---------------------------------------------------------------------------
# S. R3-10 - UNC candidates in repr form are paths, escaped newlines are not
# ---------------------------------------------------------------------------
"""R3-10: a UNC candidate needs a host and a share; a lone escape sequence does not."""

_UNC_FORMS = [
    r"\\server\share\Acme",
    r"\\server\\share\\Acme",
    repr(r"\\server\share\Acme"),
    r"\\\\server\\share\\Acme",
]


@pytest.mark.parametrize("raw", _UNC_FORMS)
def test_s_unc_in_every_escaping_form_is_redacted(raw: str) -> None:
    """Doubled backslashes from repr() are still UNC paths and must not leak."""
    redacted = Redactor().redact(raw)
    for leaked in ("server", "share", "Acme"):
        assert leaked not in redacted
    privacy_gate(redacted)


@pytest.mark.parametrize(
    "raw",
    [
        r'x.split("\n")',
        r'x.split("\\n")',
        r'value = text.split("\t")',
        r'message = "a\nb"',
        'json event: {"tb": "  x.split(\\"\\n\\")\\n"}',
    ],
)
def test_s_escaped_newline_and_quote_sequences_are_not_unc_paths(raw: str) -> None:
    """A backslash plus one escape letter is not a host, so no path candidate starts."""
    assert Redactor().redact(raw) == raw
    privacy_gate(raw)


# ---------------------------------------------------------------------------
# T. R3-12 - a slash after "<" is a closing tag, not a path start
# ---------------------------------------------------------------------------
"""R3-12: `</tag>` must survive redaction; a real path after whitespace still redacts."""


@pytest.mark.parametrize(
    "raw",
    [
        "model said <b> and </i>",
        "<path>/usr/bin</path>",
        "the model said </html> and </body>",
        "a[1]</b>",
    ],
)
def test_t_closing_tags_are_not_path_candidates(raw: str) -> None:
    """A `/` directly after `<` opens a closing tag, so no candidate starts there."""
    assert Redactor().redact(raw) == raw
    privacy_gate(raw)


def test_t_real_paths_after_a_tag_still_redact() -> None:
    """Excluding the tag case must not blind the matcher to a real path."""
    redacted = Redactor().redact("</b> /Volumes/Audits/AcmeBank/x.json")
    assert "AcmeBank" not in redacted
    assert "Volumes" not in redacted
    privacy_gate(redacted)


# ---------------------------------------------------------------------------
# U. R3-9 - the diagnosis reuses the bundle placeholder numbering
# ---------------------------------------------------------------------------
"""R3-9: <PATH_2> must mean the same path in the report and in the AI diagnosis."""

_FIRST = "/Volumes/Audits/FirstCorp/a.json"
_SECOND = "/Volumes/Billing/SecondCorp/b.json"


def test_u_diagnosis_shares_the_bundle_placeholder_numbering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path the bundle already named keeps that name in the appended diagnosis."""
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", TtyStringIO("y\n\n"))
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())

    class FakeBackend:
        def available(self) -> tuple[bool, str]:
            return True, "ok"

        def complete(self, prompt: str, *, system: str | None = None, timeout: float = 120) -> str:
            return f"the problem is in {_SECOND}"

    monkeypatch.setattr(flow, "get_backend", lambda config: FakeBackend())
    with RunLog(command="collect", args=["collect"], directory=tmp_path / "logs") as runlog:
        ctx = CrashContext(
            RuntimeError(f"cannot read {_FIRST} then {_SECOND}"),
            runlog,
            "collect",
            ["collect"],
            tmp_path / "crash" / "shared-redactor",
        )
        result = flow.handle_crash(ctx, out=TtyStringIO(), err=TtyStringIO())

    report = result.report_path.read_text(encoding="utf-8")
    marker = "## AI-generated, unverified diagnosis"
    body, block = report.split(marker, 1)
    for secret in ("FirstCorp", "SecondCorp", "Volumes", "Audits", "Billing"):
        assert secret not in report
    assert "<PATH_1>" in body and "<PATH_2>" in body
    # The diagnosis names the second path again, so it must reuse <PATH_2>, not restart at
    # <PATH_1> the way a fresh Redactor would.
    assert block.count("<PATH_") == 1
    assert "<PATH_2>" in block
    assert "<PATH_1>" not in block
    privacy_gate(report)
    assert Redactor().redact(f"a {_FIRST} b {_SECOND}") == "a <PATH_1> b <PATH_2>"
