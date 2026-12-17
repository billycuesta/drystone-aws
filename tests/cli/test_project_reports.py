"""drystone project reports: opens the reports folder or the newest report, never a real app."""

import io
import os
from datetime import UTC, datetime

from drystone.cli.main import build_parser, main
from drystone.project.store import create_project, project_dir
from drystone.report import store
from tests.project.test_project_store import make_project


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    code = main(list(args), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def saved_reports(slug="acme"):
    create_project(make_project(slug, last_opened_at=datetime(2026, 1, 1, tzinfo=UTC)))
    reports = project_dir(slug) / "reports"
    reports.mkdir()
    return reports


def test_reports_opens_the_reports_folder(launches):
    reports = saved_reports()

    code, out, err = run_cli("project", "reports", "acme")

    assert code == 0 and not err
    assert launches == [reports.absolute()]
    assert str(reports.absolute()) in out


def test_latest_opens_the_newest_report(launches):
    reports = saved_reports()
    older = reports / "report-old.html"
    newer = reports / "report-new.html"
    older.write_text("<html>old</html>", encoding="utf-8")
    newer.write_text("<html>new</html>", encoding="utf-8")
    os.utime(older, (1_000_000, 1_000_000))
    os.utime(newer, (2_000_000, 2_000_000))

    code, _, _ = run_cli("project", "reports", "acme", "--latest")

    assert code == 0
    assert launches == [newer.absolute()]


def test_latest_without_any_report_says_so(launches):
    saved_reports()

    code, _, err = run_cli("project", "reports", "acme", "--latest")

    assert code == 1
    assert "no reports yet" in err
    assert launches == []


def test_missing_project_is_a_clear_error(launches):
    code, _, err = run_cli("project", "reports", "ghost")

    assert code == 1
    assert "ghost" not in err or "not found" in err.lower()
    assert launches == []


def test_project_without_a_reports_folder_is_a_clear_error(launches):
    create_project(make_project("bare", last_opened_at=datetime(2026, 1, 1, tzinfo=UTC)))

    code, _, err = run_cli("project", "reports", "bare")

    assert code == 1
    assert "no reports yet" in err
    assert launches == []


def test_failed_opener_reports_the_path_and_fails(monkeypatch):
    reports = saved_reports()
    monkeypatch.setattr(store, "launch", lambda path: False)

    code, _, err = run_cli("project", "reports", "acme")

    assert code == 1
    assert str(reports.absolute()) in err


def test_explicit_open_ignores_the_report_open_switch(monkeypatch, launches):
    reports = saved_reports()
    monkeypatch.setenv(store.REPORT_OPEN_DISABLED_ENV, "1")

    code, _, _ = run_cli("project", "reports", "acme")

    assert code == 0
    assert launches == [reports.absolute()]


def test_help_lists_the_reports_command():
    text = build_parser().format_help()

    assert "drystone project reports <project> [--latest]" in text


def test_projects_dir_option_targets_the_same_projects_folder(tmp_path, launches):
    base = tmp_path / "Dir ñ"
    create_project(make_project("acme", last_opened_at=datetime(2026, 1, 1, tzinfo=UTC)), base=base)
    reports = base / "acme" / "reports"
    reports.mkdir()
    (reports / "report.html").write_text("<html></html>", encoding="utf-8")

    code, out, err = run_cli("project", "reports", "acme", "--latest", "--projects-dir", str(base))

    assert code == 0 and not err
    assert launches == [(reports / "report.html").absolute()]
    assert str(reports / "report.html") in out


def test_projects_dir_option_missing_project_is_a_clear_error(tmp_path, launches):
    code, _, err = run_cli("project", "reports", "ghost", "--projects-dir", str(tmp_path))

    assert code == 1
    assert launches == []
