"""Known values are masked and independently gated by the CLI crash flow."""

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
from drystone.project import store
from drystone.project.models import NO_FRAMEWORK, ProjectModel

_SLUG = "sample-woodwork"
_NAME = 'Sample & Co (West) [Café "Blue"]'
_PROFILE = "sample-audit/west"


class _TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def private_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, str]:
    home = tmp_path / "Synthetic Home & Co (West) [A]"
    data = tmp_path / "Synthetic Clients (West) [B] & Co"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("CI", "1")
    return str(home), str(store.projects_dir())


def _save_project(profile: str = _PROFILE) -> None:
    now = datetime.now(UTC)
    store.create_project(
        ProjectModel(
            slug=_SLUG,
            name=_NAME,
            account_id="0" * 12,
            partition="aws",
            profile=profile,
            framework=NO_FRAMEWORK,
            created_at=now,
            last_opened_at=now,
        )
    )


def _crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, detail: str) -> tuple[dict, str, str]:
    class LoggedRun(RunLog):
        def run_start(self, *, version: str, git_commit: str | None = None) -> None:
            super().run_start(version=version, git_commit=git_commit)
            self.event("synthetic-probe", detail=detail)

    def fail(*args: object) -> None:
        raise RuntimeError(detail)

    monkeypatch.setattr(cli_main, "RunLog", LoggedRun)
    monkeypatch.setattr(cli_main, "_verify", fail)
    err = _TTY()
    assert cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err) == cli_main.EXIT_ERROR
    (directory,) = (tmp_path / "state" / "drystone" / "crash").iterdir()
    payload = json.loads((directory / "bundle.json").read_text(encoding="utf-8"))
    report = (directory / "report.md").read_text(encoding="utf-8")
    return payload, report, err.getvalue()


def _spellings(value: str) -> tuple[str, ...]:
    windows = value.upper().replace("/", "\\")
    return (
        value,
        value.swapcase(),
        windows,
        json.dumps(windows)[1:-1],
        json.dumps(value)[1:-1].replace("/", r"\/"),
        quote(value.upper(), safe=""),
        quote_plus(windows),
        quote(value, safe="/"),
        quote(value.lower().replace("/", "\\"), safe="\\"),
    )


def test_crash_masks_known_values_in_message_traceback_and_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, private_roots: tuple[str, str]
) -> None:
    _save_project()
    home, projects = private_roots
    raw = (
        f"{home}/notes.txt",
        f"{projects}/{_SLUG}/project.json",
        f"/srv/{_NAME}/{_SLUG}/result.json",
        _PROFILE,
    )
    detail = "Synthetic failure: " + " | ".join(form for value in raw for form in _spellings(value))
    payload, report, _ = _crash(tmp_path, monkeypatch, detail)

    (probe,) = (event for event in payload["run_log_events"] if event["event"] == "synthetic-probe")
    exc = payload["exception"]
    for text in (exc["message"], exc["traceback"], probe["detail"], report):
        assert "Synthetic failure" in text
        for value in (*private_roots, _SLUG, _NAME, _PROFILE, "Synthetic Clients", "Sample & Co"):
            assert all(form.casefold() not in text.casefold() for form in _spellings(value))
    assert "<PROJECT_" in report
    assert "<PROFILE_" in report


@pytest.mark.parametrize("profile", ["n", "qx", "default"])
def test_crash_masks_common_profiles_only_as_whole_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    private_roots: tuple[str, str],
    profile: str,
) -> None:
    _save_project(profile)
    escaped = rf"\u{ord(profile[0]):04x}" + profile[1:].upper()
    encoded = f"%{ord(profile[0]):02x}" + profile[1:].upper()
    unrelated = f"x{profile} {profile}ing {profile}-suffix"
    monkeypatch.delenv("CI")
    monkeypatch.setattr(flow.sys, "stdin", _TTY("n\ny\n"))

    def fake_open_issue(*, title: str, report_path: Path, out: io.StringIO) -> bool:
        print("Synthetic issue opened", file=out)
        return True

    monkeypatch.setattr(flow, "open_issue", fake_open_issue)
    payload, report, output = _crash(
        tmp_path,
        monkeypatch,
        f"Unrelated: {unrelated}. Chosen: ({profile.upper()} {escaped} {encoded})",
    )

    message = payload["exception"]["message"]
    assert unrelated in message
    assert f"({profile.upper()}" not in message
    assert escaped not in message
    assert encoded not in message
    assert message.count("<PROFILE_1>") == 3
    assert unrelated in report
    assert "Synthetic issue opened" in output


@pytest.mark.parametrize("source", ["home", "projects", "name", "slug", "profile"])
@pytest.mark.parametrize("form", range(len(_spellings("example"))))
def test_crash_refuses_both_destinations_when_a_known_value_remains(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    private_roots: tuple[str, str],
    source: str,
    form: int,
) -> None:
    _save_project()
    home, projects = private_roots
    values = {"home": home, "projects": projects, "name": _NAME, "slug": _SLUG, "profile": _PROFILE}
    leak = _spellings(values[source])[form]
    render_report = bundle.render_report

    def render_with_leak(*args: object, **kwargs: object) -> str:
        return render_report(*args, **kwargs) + f"\nUnmasked: {leak}\n"

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("a report with a known private value must not reach AI or GitHub")

    monkeypatch.delenv("CI")
    monkeypatch.setattr(flow.sys, "stdin", _TTY("y\ny\n"))
    monkeypatch.setattr(bundle, "render_report", render_with_leak)
    monkeypatch.setattr(flow, "load_config", forbidden)
    monkeypatch.setattr(flow, "open_issue", forbidden)
    payload, report, output = _crash(tmp_path, monkeypatch, "Synthetic failure")

    assert payload["redaction_complete"] is True
    assert f"Unmasked: {leak}" in report
    for destination in ("AI analysis", "GitHub issue"):
        blocked = f"{destination} skipped: privacy gate blocked outgoing text: known private value"
        assert blocked in output
