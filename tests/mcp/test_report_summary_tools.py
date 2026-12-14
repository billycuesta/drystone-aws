"""report_create's detail argument, through the in-memory MCP client."""

import json

from tests.mcp.test_report_tools import create, reports
from tests.report.test_report_data import saved_project


def sidecar_of(tmp_path, slug):
    (file,) = reports(tmp_path, slug).glob("*.html")
    return file, json.loads(file.with_suffix(".json").read_text(encoding="utf-8"))


def test_a_phase_request_without_detail_returns_the_summary(tmp_path):
    slug = saved_project(tmp_path)

    out = create(tmp_path, slug, title="Phase 7", phase="phase-7")

    file, sidecar = sidecar_of(tmp_path, slug)
    assert sidecar["detail"] == "summary"
    assert 'class="item-data"' not in file.read_text(encoding="utf-8")
    assert "<" not in out
    assert len(out.splitlines()) < 15


def test_detail_full_is_passed_through_and_keeps_the_item_pages(tmp_path):
    slug = saved_project(tmp_path)

    create(tmp_path, slug, title="Phase 4", phase="phase-4", detail="full")

    file, sidecar = sidecar_of(tmp_path, slug)
    assert sidecar["detail"] == "full"
    assert 'class="item-data"' in file.read_text(encoding="utf-8")
