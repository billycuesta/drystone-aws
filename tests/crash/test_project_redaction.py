"""Exercise saved-project redaction through the CLI crash flow."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from drystone.cli import main as cli_main
from drystone.crash import flow
from drystone.project import store


class _TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def _crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, project_name: str
) -> tuple[dict, str, str]:
    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError(f"Could not inspect project '{project_name}'")

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(cli_main, "_verify", fail)
    err = _TTY()
    assert cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err) == cli_main.EXIT_ERROR
    (bundle_dir,) = (tmp_path / "state" / "drystone" / "crash").iterdir()
    payload = json.loads((bundle_dir / "bundle.json").read_text(encoding="utf-8"))
    report = (bundle_dir / "report.md").read_text(encoding="utf-8")
    return payload, report, err.getvalue()


@pytest.mark.parametrize(
    ("name", "visible_name", "placeholder"),
    [
        ("example-invalid-project", "example-invalid-project", "<PROJECT_"),
        ("example-in\u200bvalid-project", "example-invalid-project", "<PROJECT_"),
        ("qx", "qx", "<PROFILE_"),
    ],
)
def test_invalid_saved_project_folder_is_redacted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    visible_name: str,
    placeholder: str,
) -> None:
    folder = store.projects_dir() / name
    folder.mkdir(parents=True)
    (folder / "project.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("CI", "1")

    payload, report, _ = _crash(tmp_path, monkeypatch, name)

    assert name not in payload["exception"]["message"]
    assert visible_name not in json.dumps(payload)
    assert visible_name not in report
    assert placeholder in report
    assert payload["redaction_complete"] is False


def test_crash_recovers_name_and_profile_from_invalid_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    slug = "example-invalid-project"
    name = "Example Display Name"
    profile = "example-audit-profile"
    folder = store.projects_dir() / slug
    folder.mkdir(parents=True)
    (folder / "project.json").write_text(
        json.dumps({"name": name, "profile": profile}), encoding="utf-8"
    )
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(flow.sys, "stdin", _TTY("n\nn\n"))

    payload, report, output = _crash(tmp_path, monkeypatch, f"{slug} ({name}) using {profile}")

    for identifier in (slug, name, profile):
        assert identifier not in json.dumps(payload)
        assert identifier not in report
    assert "<PROJECT_" in report
    assert "<PROFILE_" in report
    assert payload["redaction_complete"] is True
    assert "Analyse the crash with AI?" in output
    assert "Open a GitHub issue with this report?" in output


@pytest.mark.parametrize(
    "fields",
    [{"name": "Example Partial Name"}, {"name": [], "profile": "example-partial-profile"}],
)
def test_crash_blocks_sharing_when_an_invalid_project_has_only_one_identifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fields: dict
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("an incompletely redacted report must not reach AI or GitHub")

    slug = "example-partial-project"
    folder = store.projects_dir() / slug
    folder.mkdir(parents=True)
    (folder / "project.json").write_text(json.dumps(fields), encoding="utf-8")
    recoverable = store.projects_dir() / "example-recoverable-project"
    recoverable.mkdir()
    name = "Example Recoverable Name"
    profile = "example-recoverable-profile"
    (recoverable / "project.json").write_text(
        json.dumps({"name": name, "profile": profile}), encoding="utf-8"
    )
    monkeypatch.delenv("CI", raising=False)
    stdin = _TTY("y\ny\n")
    monkeypatch.setattr(flow.sys, "stdin", stdin)
    monkeypatch.setattr(flow, "load_config", forbidden)
    monkeypatch.setattr(flow, "open_issue", forbidden)
    identifiers = [slug, recoverable.name, name, profile]
    identifiers.extend(value for value in fields.values() if isinstance(value, str))

    payload, report, output = _crash(tmp_path, monkeypatch, ", ".join(identifiers))

    for identifier in identifiers:
        assert identifier not in json.dumps(payload)
        assert identifier not in report
    assert payload["redaction_complete"] is False
    assert "Incomplete redaction" in report
    assert "AI and GitHub sharing blocked" in output
    assert "[y/N]" not in output
    assert stdin.tell() == 0


def test_crash_reads_raw_project_folders_when_enumeration_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def cannot_list() -> store.ProjectList:
        raise OSError("project enumeration failed")

    name = "example-fallback-project"
    (store.projects_dir() / name).mkdir(parents=True)
    monkeypatch.setattr(store, "list_projects", cannot_list)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(flow.sys, "stdin", _TTY("n\nn\n"))

    payload, report, output = _crash(tmp_path, monkeypatch, name)

    assert name not in json.dumps(payload)
    assert name not in report
    assert "<PROJECT_" in report
    assert payload["redaction_complete"] is False
    assert "AI and GitHub sharing blocked" in output
    assert "Analyse the crash with AI?" not in output
    assert "Open a GitHub issue with this report?" not in output


def test_crash_refuses_ai_and_github_when_project_folders_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("an incompletely redacted report must not reach AI or GitHub")

    root = store.projects_dir()
    root.parent.mkdir(parents=True)
    root.touch()  # Neither project listing nor a raw directory scan is possible.
    monkeypatch.delenv("CI", raising=False)
    stdin = _TTY("y\ny\n")
    monkeypatch.setattr(flow.sys, "stdin", stdin)
    monkeypatch.setattr(flow, "load_config", forbidden)
    monkeypatch.setattr(flow, "open_issue", forbidden)

    payload, report, output = _crash(tmp_path, monkeypatch, "example-unreadable-project")

    assert payload["redaction_complete"] is False
    assert "Incomplete redaction" in report
    assert "AI and GitHub sharing blocked" in output
    assert "do not share" in report.lower()
    assert "[y/N]" not in output
    assert stdin.tell() == 0
