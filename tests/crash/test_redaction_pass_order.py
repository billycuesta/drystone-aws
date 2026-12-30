"""Crash bundles scrub intact secrets and roots before structured redaction."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, quote_plus

import pytest

from drystone.cli import main as cli_main
from drystone.core.runlog import RunLog
from drystone.crash import bundle, flow
from drystone.crash.gate import PrivacyLeakError, known_value_gate
from drystone.project import store
from drystone.project.models import NO_FRAMEWORK, ProjectModel


@pytest.fixture
def local_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "Users" / "Bob Smith"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    monkeypatch.setenv("CI", "1")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    return home


def _crash(home: Path, monkeypatch: pytest.MonkeyPatch, detail: str) -> tuple[dict, str]:
    path = home / "Private & Co (Q1).py"
    code = compile("raise RuntimeError(detail)", str(path), "exec")

    def fail(*args: object) -> None:
        exec(code, {"detail": detail})

    monkeypatch.setattr(cli_main, "_verify", fail)
    status = cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=io.StringIO())
    assert status == cli_main.EXIT_ERROR
    (target,) = (home / "state" / "drystone" / "crash").iterdir()
    payload = json.loads((target / "bundle.json").read_text(encoding="utf-8"))
    assert payload["redaction_complete"] is True
    return payload, (target / "report.md").read_text(encoding="utf-8")


def _save_project(slug: str) -> None:
    now = datetime.now(UTC)
    store.create_project(
        ProjectModel(
            slug=slug,
            name="Synthetic Project",
            account_id="0" * 12,
            partition="aws",
            profile="example-workspace",
            framework=NO_FRAMEWORK,
            created_at=now,
            last_opened_at=now,
        )
    )


def test_crash_masks_home_before_path_parsing(
    local_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = str(local_home)
    forms = (root, quote(root, safe="/"), quote_plus(root), root.replace("/", r"\/"))
    detail = "\n".join([f"error in {root}: boom", *(f"cwd={form}" for form in forms)])
    payload, report = _crash(local_home, monkeypatch, detail)

    exc = payload["exception"]
    assert "error in " in exc["message"]
    assert ": boom" in exc["message"]
    assert exc["message"].count("cwd=") == len(forms)
    label = next(line for line in report.splitlines() if line.startswith("Bundle: "))
    bare_home_label = next(
        line
        for line in bundle.render_report(payload, local_home).splitlines()
        if line.startswith("Bundle: ")
    )
    for text in (exc["message"], exc["traceback"], label, bare_home_label, report):
        assert "Bob" not in text
        assert "Smith" not in text
        assert "Private & Co" not in text
        assert "(Q1)" not in text


@pytest.mark.parametrize(
    ("slug", "value", "expected"),
    [
        ("cedar", "Bearer prefix-cedar-suffix", "Bearer [REDACTED]"),
        ("cedar", "eyJhbGcedarMTIz.payload123.signature123", "[REDACTED]"),
        ("cedar", "sk-ant-prefix-cedar-suffix", "[REDACTED]"),
        ("cedar", "Aa1" * 5 + "cedar" + "Zz9" * 6 + "X7", "[REDACTED]"),
        ("token", "token=synthetic-credential", "<PROJECT_1>=[REDACTED]"),
    ],
    ids=["bearer", "jwt", "sk-ant", "aws-secret", "credential-field-is-slug"],
)
def test_crash_scrubs_credentials_before_registered_identifiers(
    local_home: Path, monkeypatch: pytest.MonkeyPatch, slug: str, value: str, expected: str
) -> None:
    _save_project(slug)
    payload, report = _crash(local_home, monkeypatch, f"failure: {value}")

    assert payload["exception"]["message"] == f"failure: {expected}"
    assert f"failure: {expected}" in payload["exception"]["traceback"]
    assert f"failure: {expected}" in report


@pytest.mark.parametrize("source", ["environment", "argv"])
def test_crash_masks_and_gates_both_profile_spellings(
    local_home: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    raw = "cedar\u200b-workspace"
    neutral = "cedar-workspace"
    detail = f"Profile probe: {raw}"
    if source == "environment":
        monkeypatch.setenv("AWS_PROFILE", raw)
        write = flow.write_crash_bundle
        captured: list[bundle.CrashBundle] = []

        def capture(
            exc: BaseException,
            *,
            runlog: bundle.RunLogWithIdentity,
            command: str | None,
            args: list[str],
            bundle_dir: Path | None,
        ) -> bundle.CrashBundle:
            result = write(exc, runlog=runlog, command=command, args=args, bundle_dir=bundle_dir)
            captured.append(result)
            return result

        monkeypatch.setattr(flow, "write_crash_bundle", capture)
        payload, report = _crash(local_home, monkeypatch, detail)
        assert payload["exception"]["message"] == "Profile probe: <PROFILE_1>"
        (crash,) = captured
    else:
        args = ["collect", "--profile", raw]
        with RunLog(command="collect", args=args) as log:
            crash = bundle.write_crash_bundle(
                RuntimeError(detail), runlog=log, command="collect", args=args
            )
        report = crash.report_path.read_text(encoding="utf-8")

    assert "Profile probe: <PROFILE_1>" in report
    assert raw not in report
    assert neutral not in report
    for leaked in (raw, neutral):
        with pytest.raises(PrivacyLeakError, match="known private value"):
            known_value_gate(f"Profile probe: {leaked}", crash.redactor.known_values)
