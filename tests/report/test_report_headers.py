"""Every page header the reading tools emit is recognised, in every project language.

The in-memory MCP server is driven exactly as the report does. A synthetic project is used.
"""

import asyncio
import itertools
import re

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase, list_phases
from drystone.project.models import PROJECT_LANGUAGES
from drystone.report import ReportError, item_data_blocks, render_report
from drystone.report import data as report_data
from drystone.report.render import ReportHeader
from tests.mcp.test_reading import (
    call_server_tool,
    evidence_footer,
    unalias,
    untrusted_payload,
    without_long_read_notice,
)
from tests.report.test_report_data import role, saved_project

LANGUAGES = pytest.mark.parametrize("language", PROJECT_LANGUAGES)


def headers_of(language, page, total):
    """The English fixed header or the localized label: the two forms the tools emit."""
    return {
        f"Page {page} of {total}",
        engine_text("segmentation.page", language, page=page, total=total),
    }


def expected_pages(tmp_path, slug, item_id, **options):
    """(header, text without wrapper) per page, taken straight from phase_facts."""
    pages = []
    number, total = 1, 1
    while number <= total:
        output = call_server_tool(
            build_server(slug, base=tmp_path),
            "phase_facts",
            item_id=item_id,
            page=number,
            **options,
        )
        head, _, rest = output.partition("\n")
        match = re.fullmatch(r"(?:Page|Página) (\d+) (?:of|de) (\d+)", head)
        if match:
            total = int(match[2])
            output = rest
        payload, *footer = evidence_footer(output)
        body = untrusted_payload(payload)
        pages.append((head if match else "", "\n".join([body, *footer]) if footer else body))
        number += 1
    return pages


def build(tmp_path, slug, **request):
    return asyncio.run(item_data_blocks(slug, tmp_path, **request))


@LANGUAGES
@pytest.mark.parametrize("item_id", ["7.1"])
def test_report_text_equals_the_item_page_for_every_page(tmp_path, language, item_id):
    slug = saved_project(
        tmp_path, [role(f"role-{n:03d}", f"s3:Get{n}*") for n in range(40)], language=language
    )
    expected = expected_pages(tmp_path, slug, item_id)
    pages = [b for b in build(tmp_path, slug, items=[item_id]) if b.type == "item_data"]
    assert len(pages) == len(expected)
    for block, (head, text) in zip(pages, expected, strict=True):
        assert without_long_read_notice(block.text) == text
        assert block.pages == len(expected)
        if head:
            assert head in headers_of(language, block.page, len(expected))
            assert head not in block.text


NOTICE = {
    "en": "showing 200 of {n} rows; the item report has the rest",
    "es": "mostrando 200 de {n} filas; el informe del ítem tiene el resto",
}


def row_lines(text):
    return [line for line in text.split("\n")[1:] if line and not line.startswith("[[")]


@LANGUAGES
def test_capped_item_text_equals_the_item_page_for_the_rows_shown(tmp_path, language):
    slug = saved_project(
        tmp_path, [role(f"role-{n:03d}", f"s3:Get{n}*") for n in range(40)], language=language
    )
    expected = [
        (head, without_long_read_notice(text))
        for head, text in expected_pages(tmp_path, slug, "5.3", detail=True)
    ]
    originals = [text for _, text in expected]
    everything = [row for text in originals for row in row_lines(text)]
    assert len(everything) > 200

    blocks = build(tmp_path, slug, items=["5.3"])
    pages = [b for b in blocks if b.type == "item_data"]
    counts = [len(row_lines(text)) for text in originals]
    last = next(n for n, done in enumerate(itertools.accumulate(counts), start=1) if done >= 200)

    assert [b.page for b in pages] == list(range(1, last + 1))
    assert all(b.pages == len(expected) for b in pages)
    assert [row for b in pages for row in row_lines(b.text)] == everything[:200]
    for block, text in zip(pages[:-1], originals, strict=False):
        assert unalias(block.text) == text
    (limit,) = [b for b in blocks if b.type == "row_limit"]
    assert (limit.shown, limit.total, limit.start) == (200, len(everything), 1)
    document = render_report(blocks, ReportHeader("Demo", "2026-12-11", None, language))
    assert NOTICE[language].format(n=len(everything)) in document


def test_localized_header_is_recognised_for_every_language_label():
    for language in PROJECT_LANGUAGES:
        text = engine_text("segmentation.page", language, page=3, total=12) + "\nbody"
        assert report_data._split_header(text) == (12, "body"), language
    assert report_data._split_header("Page 2 of 5\nbody") == (5, "body")
    assert report_data._split_header("no header\nbody") is None


@LANGUAGES
def test_unwrappable_page_names_item_and_page(tmp_path, language, monkeypatch):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")], language=language)
    monkeypatch.setattr(report_data, "_OPEN", re.compile(r"never-matches"))
    with pytest.raises(ReportError, match=r"item 5\.3 page 1"):
        build(tmp_path, slug, items=["5.3"])


@LANGUAGES
def test_every_item_of_every_phase_can_be_built(tmp_path, language):
    slug = saved_project(tmp_path, snapshot=False, language=language)
    checked = 0
    for phase in list_phases():
        if not phase.available:
            with pytest.raises(ReportError, match="phase is not available"):
                build(tmp_path, slug, phase=phase.id)
            continue
        blocks = build(tmp_path, slug, phase=phase.id)
        items = get_phase(phase.id).items
        titles = [b for b in blocks if b.type == "title"]
        assert len(titles) == len(items), phase.id
        for item in items:
            data = [b for b in blocks if b.type == "item_data" and b.item == item.id]
            assert data, item.id
            assert [b.page for b in data] == list(range(1, len(data) + 1)), item.id
            assert all(b.text and "drystone-untrusted" not in b.text for b in data), item.id
            checked += 1
    assert checked > 0
