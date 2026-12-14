"""The on-demand report is stored in the project reports folder and never overwritten."""

import os
from datetime import UTC, datetime

import pytest

from drystone.project.models import ProjectModel
from drystone.project.store import create_project, project_dir
from drystone.report import ReportError, store_report


def make_project(base):
    create_project(
        ProjectModel(
            slug="acme",
            name="Acme",
            account_id="123456789012",
            partition="aws",
            profile="audit",
            regions=("us-east-1",),
            framework="none",
            style=None,
            created_at=datetime(2025, 1, 1, tzinfo=UTC),
            last_opened_at=datetime(2025, 1, 1, tzinfo=UTC),
        ),
        base=base,
    )
    return base


def test_report_is_written_into_the_project_reports_folder(tmp_path):
    base = make_project(tmp_path / "projects")

    path = store_report("acme", "<html>one</html>", stem="report-2026-12-10", base=base)

    assert path.parent == project_dir("acme", base=base) / "reports"
    assert path.read_text(encoding="utf-8") == "<html>one</html>"
    assert path.stat().st_mode & 0o777 == 0o600


def test_repeated_stem_gets_a_new_name_and_keeps_the_first_file(tmp_path):
    base = make_project(tmp_path / "projects")

    first = store_report("acme", "<html>one</html>", stem="report", base=base)
    second = store_report("acme", "<html>two</html>", stem="report", base=base)

    assert first != second
    assert first.read_text(encoding="utf-8") == "<html>one</html>"
    assert second.read_text(encoding="utf-8") == "<html>two</html>"


def test_existing_file_at_the_target_name_is_never_overwritten(tmp_path):
    base = make_project(tmp_path / "projects")
    reports = project_dir("acme", base=base) / "reports"
    reports.mkdir()
    (reports / "report.html").write_text("keep me", encoding="utf-8")

    path = store_report("acme", "<html>new</html>", stem="report", base=base)

    assert (reports / "report.html").read_text(encoding="utf-8") == "keep me"
    assert path.name != "report.html"
    assert path.read_text(encoding="utf-8") == "<html>new</html>"


@pytest.mark.parametrize("stem", ["", "../escape", "nested/name", ".hidden", "a b", "x" * 200])
def test_unsafe_or_unusable_stems_are_rejected(tmp_path, stem):
    base = make_project(tmp_path / "projects")

    with pytest.raises(ReportError):
        store_report("acme", "<html></html>", stem=stem, base=base)
    assert not (project_dir("acme", base=base) / "reports").exists()


def test_symlinked_reports_folder_is_refused_and_nothing_is_written(tmp_path):
    base = make_project(tmp_path / "projects")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, project_dir("acme", base=base) / "reports")

    with pytest.raises(ReportError):
        store_report("acme", "<html></html>", stem="report", base=base)
    assert list(elsewhere.iterdir()) == []
