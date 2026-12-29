"""Exercise redaction of all projects-folder entries through the crash command."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from drystone.cli import main as cli_main
from drystone.crash import flow
from drystone.project import store
from drystone.project.models import NO_FRAMEWORK, ProjectModel


class _TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize("extra_entry", ["directory", "file", "symlink", None])
def test_crash_redacts_projects_folder_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra_entry: str | None
) -> None:
    now = datetime.now(UTC)
    profile = "sample-project-profile"
    project = ProjectModel(
        slug="sample-saved-project",
        name="Sample Project Display Name",
        account_id="0" * 12,
        partition="aws",
        profile=profile,
        framework=NO_FRAMEWORK,
        created_at=now,
        last_opened_at=now,
    )
    saved_dir = store.create_project(project)
    identifiers = [project.slug, project.name, profile]
    if extra_entry is not None:
        entry = saved_dir.parent / f"sample-extra-{extra_entry}"
        if extra_entry == "directory":
            entry.mkdir()
        elif extra_entry == "file":
            entry.touch()
        else:
            entry.symlink_to(saved_dir, target_is_directory=True)
        identifiers.append(entry.name)

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError(f"Could not inspect: {', '.join(identifiers)}")

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("the crash command must not call AI or GitHub in this test")

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("CI", raising=False)
    answers = "y\ny\n" if extra_entry else "n\nn\n"
    stdin = _TTY(answers)
    monkeypatch.setattr(flow.sys, "stdin", stdin)
    monkeypatch.setattr(flow, "load_config", forbidden)
    monkeypatch.setattr(flow, "open_issue", forbidden)
    monkeypatch.setattr(cli_main, "_verify", fail)
    err = _TTY()

    assert cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err) == cli_main.EXIT_ERROR

    (bundle_dir,) = (tmp_path / "state" / "drystone" / "crash").iterdir()
    bundle = (bundle_dir / "bundle.json").read_text(encoding="utf-8")
    report = (bundle_dir / "report.md").read_text(encoding="utf-8")
    output = err.getvalue()
    for identifier in identifiers:
        assert identifier not in bundle
        assert identifier not in report
    assert "<PROJECT_" in report
    assert "<PROFILE_" in report
    complete = extra_entry is None
    assert json.loads(bundle)["redaction_complete"] is complete
    assert ("Incomplete redaction" in report) is not complete
    assert ("AI and GitHub sharing blocked" in output) is not complete
    assert ("Analyse the crash with AI?" in output) is complete
    assert ("Open a GitHub issue with this report?" in output) is complete
    assert stdin.tell() == (len(answers) if complete else 0)
