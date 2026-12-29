"""Private path prefixes must not survive crash-bundle identifier redaction."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from drystone.cli import main as cli_main
from drystone.crash import bundle, flow
from drystone.privacy import privacy_gate, redact_for_sharing
from drystone.project import store


class _TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_invalid_project_path_is_masked_in_crash_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    username = "example-crash-user"
    slug = "example-broken-project"
    name = "Example Broken Project"
    monkeypatch.setenv("HOME", str(tmp_path / "home" / username))
    monkeypatch.delenv("XDG_DATA_HOME")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CI", "1")
    project_file = store.projects_dir() / slug / "project.json"
    project_file.parent.mkdir(parents=True)
    project_file.write_text(
        json.dumps({"name": name, "profile": "example-crash-profile"}), encoding="utf-8"
    )

    def fail(*args: object) -> None:
        store.load_project(slug)

    monkeypatch.setattr(cli_main, "_verify", fail)
    code = cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=io.StringIO())
    assert code == cli_main.EXIT_ERROR
    (target,) = (tmp_path / "state" / "drystone" / "crash").iterdir()
    payload = json.loads((target / "bundle.json").read_text(encoding="utf-8"))
    report = (target / "report.md").read_text(encoding="utf-8")

    for text in (payload["exception"]["message"], payload["exception"]["traceback"]):
        assert "<PATH>/drystone/projects/<PROJECT_" in text
        for identifier in (username, slug, name):
            assert identifier not in text
    for text in (json.dumps(payload["run_log_events"]), report):
        for identifier in (username, slug, name):
            assert identifier not in text


@pytest.mark.parametrize(
    "leak",
    [
        "/home/example-crash-user/projects/<PROJECT_1>/project.json",
        r"C:\Users\example-crash-user\<PROJECT_1>\project.json",
        "file:///home/example-crash-user/<PROJECT_1>/project.json",
        "/root/<PROJECT_1>/project.json",
        "/Users/example-crash-user/<PROJECT_1>",
    ],
)
def test_crash_sharing_gate_blocks_path_with_later_placeholder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak: str
) -> None:
    def fail(*args: object) -> None:
        raise RuntimeError("synthetic crash")

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("a report with a private absolute path must not reach GitHub")

    render_report = bundle.render_report

    def render_with_leak(*args: object, **kwargs: object) -> str:
        # Simulate a redaction miss at the report boundary; test the gate independently.
        return render_report(*args, **kwargs) + f"\nUnmasked: {leak}\n"

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(flow.sys, "stdin", _TTY("n\ny\n"))
    monkeypatch.setattr(cli_main, "_verify", fail)
    monkeypatch.setattr(bundle, "render_report", render_with_leak)
    monkeypatch.setattr(flow, "open_issue", forbidden)

    err = _TTY()
    code = cli_main.main(["verify", "snapshot"], out=io.StringIO(), err=err)
    assert code == cli_main.EXIT_ERROR
    blocked = "GitHub issue skipped: privacy gate blocked outgoing text: absolute-path"
    assert blocked in err.getvalue()


@pytest.mark.parametrize("root", ["/evidence/", "/aws/"])
def test_public_prefix_before_placeholder_stays_readable(root: str) -> None:
    path = f"{root}<ROLE_1>/result.json"

    assert redact_for_sharing(path) == path
    privacy_gate(path)


@pytest.mark.parametrize(
    "path",
    [
        "/Users/someone/x/<PROJECT_1>/project.json",
        "/root/<PROJECT_1>/project.json",
        "/Users/someone/<PROJECT_1>",
    ],
)
def test_private_prefix_before_placeholder_is_masked(path: str) -> None:
    redacted = redact_for_sharing(path)

    assert redacted == "<PATH_1>"
    privacy_gate(redacted)


@pytest.mark.parametrize(
    "path",
    [
        "~/example-projects/<PROJECT_1>/project.json",
        "~/example-projects/<PROJECT_1>",
        "<PATH>/drystone/projects/<PROJECT_1>/project.json",
        "<PATH_1>/project.json",
        "/Users/<USER_1>/project.json",
        "/evidence/private-dir/<PROJECT_1>/project.json",
        "/etc/ssl/<RESOURCE_1>/certs",
    ],
)
def test_path_with_placeholder_and_no_unmasked_home_is_kept(path: str) -> None:
    assert redact_for_sharing(path) == path
    privacy_gate(path)
