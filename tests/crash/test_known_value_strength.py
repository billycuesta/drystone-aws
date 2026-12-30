"""Crash known-value matching must not regress the 0.2.10 redactor."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from drystone.cli import main as cli_main
from drystone.crash import bundle, flow
from drystone.crash.gate import PrivacyLeakError, known_value_gate
from drystone.crash.known_values import KnownValues
from drystone.crash.redact import Redactor
from drystone.project import store
from drystone.project.models import NO_FRAMEWORK, ProjectModel


class _TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture(autouse=True)
def _local_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("CI", "1")


def _save_project(profile: str) -> ProjectModel:
    now = datetime.now(UTC)
    project = ProjectModel(
        slug="acme",
        name='Example "Blue" Works',
        account_id="0" * 12,
        partition="aws",
        profile=profile,
        framework=NO_FRAMEWORK,
        created_at=now,
        last_opened_at=now,
    )
    store.create_project(project)
    return project


def _crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, detail: str) -> tuple[str, str, str]:
    def fail(*args: object) -> None:
        raise RuntimeError(detail)

    monkeypatch.setattr(cli_main, "_verify", fail)
    err = _TTY()
    assert cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err) == cli_main.EXIT_ERROR
    (directory,) = (tmp_path / "state" / "drystone" / "crash").iterdir()
    payload = json.loads((directory / "bundle.json").read_text(encoding="utf-8"))
    assert payload["redaction_complete"] is True
    return (
        payload["exception"]["message"],
        (directory / "report.md").read_text(encoding="utf-8"),
        err.getvalue(),
    )


def _inject_outgoing_leak(monkeypatch: pytest.MonkeyPatch, leak: str) -> None:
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


def _assert_refused(output: str) -> None:
    for destination in ("AI analysis", "GitHub issue"):
        assert (
            f"{destination} skipped: privacy gate blocked outgoing text: known private value"
            in output
        )


@pytest.mark.parametrize("detail", ["acme-prod failed", "acme_prod failed"])
def test_crash_masks_slug_substrings_and_refuses_a_miss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, detail: str
) -> None:
    _save_project("beta")
    _inject_outgoing_leak(monkeypatch, detail)
    message, report, output = _crash(tmp_path, monkeypatch, detail)

    assert message == detail.replace("acme", "<PROJECT_1>")
    assert report.count(detail) == 1  # Only the deliberately injected miss.
    _assert_refused(output)


def test_crash_masks_everything_the_0210_redactor_masked_on_fixed_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _save_project("beta")
    monkeypatch.setenv("AWS_PROFILE", "cedar-corp")
    cases = (
        'preACMEpost preExample "Blue" Workspost preBETApost',
        '"/Users/bob/Client & Co (Q1)/x"',
        '"/Users/bob/Client, & Co (Q1)/x"',
        '"/evidence/Acme_beta/Example "Blue" Works/result.json"',
        r'{"AcmeKey": "preExample \"Blue\" Workspost", "profile": "prebetapost"}',
        "ops@acme-corp.example.com",
        "db.acme-corp.internal",
        "ops@cedar-corp.example.com",
        "db.cedar-corp.internal",
        r"CORP\beta",
        r"CORP\\beta",
    )
    detail = "\n".join(cases)
    # The shared Redactor is unchanged since a1c1130e. Configure it as that version's
    # crash bundle did, without running the new known-value passes.
    legacy = Redactor(profiles=["cedar-corp"])
    legacy.register("PROJECT", project.slug)
    legacy.register("PROJECT", project.name)
    legacy.register("PROFILE", project.profile)
    baseline = legacy.redact(detail)
    assert baseline != detail
    for private in ("Client & Co", "Client, & Co", "beta", "acme", "cedar-corp"):
        assert private.casefold() not in baseline.casefold()
    assert "<EMAIL_1>" in baseline
    assert "<HOST_2>" in baseline

    message, report, _ = _crash(tmp_path, monkeypatch, detail)
    assert message == baseline
    assert message in report


@pytest.mark.parametrize("profile", ["bx", "fx", "nx", "rx", "tx", "ux", "uxy"])
def test_crash_masks_short_profiles_after_literal_backslashes_and_refuses_a_miss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
) -> None:
    _save_project(profile)
    detail = rf"CORP\{profile}"
    _inject_outgoing_leak(monkeypatch, detail)
    message, report, output = _crash(tmp_path, monkeypatch, f"{detail} vs pre{profile}post")

    assert message == rf"CORP\<PROFILE_1> vs pre{profile}post"
    assert report.count(detail) == 1
    _assert_refused(output)


def test_whole_token_gate_distinguishes_escape_syntax_from_decoded_values() -> None:
    values = KnownValues()
    values.add("PROFILE", "n")
    known_value_gate(json.dumps("line\nline"), values)
    known_value_gate("unrelated: nn n-suffix", values)
    for text in (r'"\u006e"', "%6e", r"CORP\\n", r"\nn"):
        with pytest.raises(PrivacyLeakError, match="known private value"):
            known_value_gate(text, values)
