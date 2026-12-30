"""Pin the shared crash schema and verify which report crosses each boundary."""

from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from drystone.core.runlog import RunLog
from drystone.crash import bundle, flow, github
from drystone.crash.types import CrashContext


class _TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture(autouse=True)
def _isolate_crash_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(bundle, "git_commit", lambda: None)


def test_shared_report_has_exact_shape(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bundle, "drystone_version", lambda: "1.2.3")
    monkeypatch.setattr(bundle.platform, "python_version", lambda: "3.11.9")
    monkeypatch.setattr(bundle.platform, "system", lambda: "Linux")
    monkeypatch.setattr(bundle.platform, "release", lambda: "6.10.2-local-build")

    with RunLog(command="verify", args=[], directory=tmp_path / "logs") as runlog:
        runlog.run_start(version="1.2.3")
        runlog.event("collector", level="error", detail="do not send these details")
        try:
            bundle.render_report({}, tmp_path)
        except KeyError as exc:
            assert exc.__traceback__ is not None
            internal = exc.__traceback__.tb_next
            assert internal is not None
            crash = bundle.write_crash_bundle(
                exc,
                runlog=runlog,
                command="verify",
                args=["verify", "synthetic argument"],
                bundle_dir=tmp_path / "crash",
            )

    assert crash.shared_report_path == crash.bundle_dir / "shared-report.md"
    assert crash.shared_report_path.read_text(encoding="utf-8") == (
        "# Shared crash report\n\n"
        "Exception: `KeyError` (module: `builtins`)\n\n"
        "Drystone: `1.2.3`\n"
        "Python: `3.11.9`\n"
        "OS: `Linux 6.10.2`\n"
        "Command: `verify`\n\n"
        "## Traceback\n\n"
        "- `external`\n"
        f"- `drystone.crash.bundle.render_report:{internal.tb_lineno}`\n\n"
        "## Recent run-log events\n\n"
        "- `run_start` (info)\n"
        "- `collector` (error)\n"
    )
    assert crash.shared_report_path.stat().st_mode & 0o777 == 0o600
    local_report = crash.report_path.read_text(encoding="utf-8")
    assert "Do not share this report" in local_report
    assert "do not send these details" in local_report
    assert "synthetic argument" in local_report


def test_external_package_has_no_module_function_or_line(tmp_path: Path) -> None:
    with RunLog(command="verify", args=[], directory=tmp_path / "logs") as runlog:
        try:
            json.JSONDecoder().raw_decode("not json")
        except json.JSONDecodeError as exc:
            crash = bundle.write_crash_bundle(
                exc, runlog=runlog, command="verify", args=[], bundle_dir=tmp_path / "crash"
            )

    report = crash.shared_report_path.read_text(encoding="utf-8")
    assert "Exception: `JSONDecodeError` (module: `json.decoder`)" in report
    assert report.split("## Traceback\n\n", 1)[1].split("\n\n", 1)[0] == "- `external`\n- `json`"


def test_ai_github_and_fallback_use_only_the_shared_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(flow.sys, "stdin", _TTY("y\ny\n"))
    monkeypatch.setattr(flow, "load_config", lambda: SimpleNamespace())
    prompts: list[str] = []
    issue_bodies: list[str] = []

    def complete(prompt: str, *, timeout: float) -> str:
        prompts.append(prompt)
        return "Diagnosis belongs in the local report only."

    def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        if "--body-file" in argv:
            path = Path(argv[argv.index("--body-file") + 1])
            assert path == tmp_path / "crash" / "shared-report.md"
            issue_bodies.append(path.read_text(encoding="utf-8"))
            return SimpleNamespace(returncode=1, stderr="simulated failure")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        flow,
        "get_backend",
        lambda config: SimpleNamespace(available=lambda: (True, ""), complete=complete),
    )
    monkeypatch.setattr(github.shutil, "which", lambda name: "gh")
    monkeypatch.setattr(github.subprocess, "run", fake_run)
    out = _TTY()
    with RunLog(command="verify", args=[], directory=tmp_path / "logs") as runlog:
        ctx = CrashContext(RuntimeError("local message"), runlog, "verify", [], tmp_path / "crash")
        result = flow.handle_crash(ctx, out=out, err=_TTY())

    shared_path = result.bundle_dir / "shared-report.md"
    shared = shared_path.read_text(encoding="utf-8")
    assert prompts == [flow.build_ai_prompt(shared)]
    assert issue_bodies == [shared]
    assert "local message" not in shared
    assert "Diagnosis belongs" not in shared
    assert "Diagnosis belongs" in result.report_path.read_text(encoding="utf-8")
    assert f"{shared_path}; send this file to the maintainer." in out.getvalue()
    assert f"{result.report_path}; send this file to the maintainer." not in out.getvalue()


@pytest.mark.parametrize(
    ("leak", "reason"),
    [
        ("synthetic-private-profile", "known private value"),
        ("example@example.invalid", "email"),
    ],
)
def test_both_gates_check_the_shared_report_before_sending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak: str, reason: str
) -> None:
    render_shared = bundle.render_shared_report

    def render_with_leak(*args, **kwargs):
        report, title = render_shared(*args, **kwargs)
        return report + leak, title

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("a report that failed its gate must not be sent")

    monkeypatch.setattr(bundle, "render_shared_report", render_with_leak)
    monkeypatch.setattr(flow, "load_config", forbidden)
    monkeypatch.setattr(flow, "open_issue", forbidden)
    monkeypatch.setattr(flow.sys, "stdin", _TTY("y\ny\n"))
    args = ["verify", "--profile", "synthetic-private-profile"]
    out = _TTY()
    with RunLog(command="verify", args=args, directory=tmp_path / "logs") as runlog:
        ctx = CrashContext(RuntimeError("boom"), runlog, "verify", args, tmp_path / "crash")
        result = flow.handle_crash(ctx, out=out, err=_TTY())

    assert not result.issue_opened
    assert not result.ai_used
    for destination in ("AI analysis", "GitHub issue"):
        blocked = f"{destination} skipped: privacy gate blocked outgoing text: {reason}"
        assert blocked in out.getvalue()
