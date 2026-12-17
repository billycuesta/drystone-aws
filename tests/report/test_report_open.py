"""Opening reports: the default app is asked once per new report, never blocking or failing."""

import subprocess
import sys
from pathlib import Path

from drystone.report import store

# Captured at import, before the autouse fixture replaces store.launch with a stub.
REAL_LAUNCH = store.launch


def test_launch_hands_one_argument_to_the_platform_opener(monkeypatch, tmp_path):
    seen = {}

    def fake_popen(command, **options):
        seen["command"] = command
        seen["options"] = options

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    target = tmp_path / "with space" / "report.html"

    assert REAL_LAUNCH(target) is True

    opener = "open" if sys.platform == "darwin" else "xdg-open"
    assert seen["command"] == [opener, str(target)]
    assert seen["options"]["stdout"] == subprocess.DEVNULL
    assert seen["options"]["stderr"] == subprocess.DEVNULL


def test_launch_reports_a_missing_opener_without_raising(monkeypatch, tmp_path):
    def missing(*_args, **_options):
        raise FileNotFoundError("xdg-open")

    monkeypatch.setattr(subprocess, "Popen", missing)

    assert REAL_LAUNCH(tmp_path / "report.html") is False


def test_new_report_is_opened_unless_disabled(monkeypatch, tmp_path, launches):
    path = tmp_path / "report.html"
    monkeypatch.delenv(store.REPORT_OPEN_DISABLED_ENV, raising=False)
    store.open_new_report(path)
    assert launches == [path]

    monkeypatch.setenv(store.REPORT_OPEN_DISABLED_ENV, "1")
    store.open_new_report(path)
    assert launches == [path]


def test_a_failing_opener_never_fails_the_report(monkeypatch, tmp_path):
    def broken(*_args, **_options):
        raise OSError("no opener")

    monkeypatch.delenv(store.REPORT_OPEN_DISABLED_ENV, raising=False)
    monkeypatch.setattr(subprocess, "Popen", broken)

    store.open_new_report(Path(tmp_path) / "report.html")
