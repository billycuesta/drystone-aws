"""Report readability: row limit notice, short citations, table cell wrapping, name paragraph."""

import asyncio
import re
from html import escape

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.project.store import project_dir
from drystone.report import ReportHeader, parse_blocks, render_report
from drystone.report.blocks import ReadableTableBlock, RowLimitBlock
from drystone.report.service import scope_highlights
from tests.mcp.test_reading import call_server_tool
from tests.report.test_report_highlights import threshold_project


@pytest.fixture(params=["en", "es"])
def language(request):
    return request.param


def header(language):
    return ReportHeader("Demo", "2026-12-17", None, language)


def item_blocks(*, tabled, language):
    title = parse_blocks([{"type": "title", "text": "5.3 Broad permissions"}])
    pages = parse_blocks(
        [{"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": "row 001 | a"}]
    )
    limit = RowLimitBlock(type="row_limit", item="5.3", shown=200, total=562, start=1)
    table = ReadableTableBlock(
        type="readable_table",
        item="5.3",
        caption="Users",
        headers=("Name",),
        rows=(("a",),),
        total=1,
    )
    return [*title, *([table] if tabled else []), *pages, limit]


def full_data(document):
    start = document.index('<details class="full-data">')
    return document[start : document.index("</details>", start)]


def test_row_limit_sits_in_full_data_as_a_grey_note_when_a_readable_table_exists(language):
    document = render_report(item_blocks(tabled=True, language=language), header(language))

    message = engine_text("report.row_cap", language, shown=200, total=562, start=1)
    assert f'<p class="note">{escape(message)}</p>' in full_data(document)
    assert 'class="notice notice-limit"' not in document
    assert engine_text("report.row_range", language, start=1, end=200) not in document


def test_row_limit_keeps_the_red_notice_and_title_range_without_a_readable_table(language):
    document = render_report(item_blocks(tabled=False, language=language), header(language))

    message = engine_text("report.row_cap", language, shown=200, total=562, start=1)
    assert 'class="notice notice-limit"' in document and escape(message) in document
    assert escape(message) not in full_data(document)
    assert engine_text("report.row_range", language, start=1, end=200) in document


def reports(tmp_path, slug):
    return list((project_dir(slug, base=tmp_path) / "reports").glob("*.html"))


def test_executive_summary_shows_no_citation_or_evidence_key(tmp_path, language):
    slug = threshold_project(tmp_path, language)
    (highlight, *_) = asyncio.run(scope_highlights(slug, tmp_path, items=["4.6", "4.7"]))
    cite = highlight.citations[0]
    short = re.search(r"/([a-z0-9_/-]+)@", cite)[1]
    summary = {
        "block": {
            "type": "executive_summary",
            "assessment": "Synthetic assessment.",
            "closing": "Synthetic closing.",
            "recommendations": "Synthetic advice.",
            "findings": [{"highlights": [highlight.id], "text": "Synthetic point."}],
        }
    }

    call_server_tool(
        build_server(slug, base=tmp_path),
        "report_create",
        title="Review",
        items=["4.6", "4.7"],
        free_blocks=[summary],
    )

    (file,) = reports(tmp_path, slug)
    document = file.read_text(encoding="utf-8")
    summary_html = document[document.index('<section class="executive-summary">') :]
    summary_html = summary_html[: summary_html.index("</section>")]
    assert "Synthetic point." in summary_html
    assert short not in summary_html
    assert cite not in document


def test_readable_table_cells_wrap_only_between_words_and_scroll_when_wide():
    document = render_report(item_blocks(tabled=True, language="en"), header("en"))

    assert "figure.table.readable { overflow-x: auto; }" in document
    assert (
        "figure.table.readable th, figure.table.readable td { overflow-wrap: normal; "
        "word-break: normal; }" in document
    )


def test_a_paragraph_repeating_the_report_name_is_not_rendered(tmp_path, language):
    slug = threshold_project(tmp_path, language)
    (highlight, *_) = asyncio.run(scope_highlights(slug, tmp_path, items=["4.6", "4.7"]))
    summary = {
        "block": {
            "type": "executive_summary",
            "assessment": "Synthetic assessment.",
            "closing": "Synthetic closing.",
            "recommendations": "Synthetic advice.",
            "findings": [{"highlights": [highlight.id], "text": "Synthetic point."}],
        }
    }

    call_server_tool(
        build_server(slug, base=tmp_path),
        "report_create",
        title="Review",
        items=["4.6", "4.7"],
        free_blocks=[summary, {"block": {"type": "paragraph", "text": "Review"}}],
    )

    (file,) = reports(tmp_path, slug)
    document = file.read_text(encoding="utf-8")
    assert 'class="agent-text"' not in document
    assert document.index('class="executive-summary"') < document.index('<nav class="index">')
