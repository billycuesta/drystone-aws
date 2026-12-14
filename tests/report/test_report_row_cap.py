"""Item pages are capped at ROW_CAP rows per item; the rest is reached by row_offset.

The item pages come from a synthetic phase_facts (no real facts are needed): each page holds
PAGE_ROWS rows and carries the same wrapper and footer layout as the reading tools.
"""

import asyncio
import inspect

import pytest

from drystone.report import ReportError, item_data_blocks, render_report
from drystone.report import data as report_data
from drystone.report.render import ReportHeader
from tests.report.test_report_data import saved_project

PAGE_ROWS = 150
NONCE = "a" * 32
HEADING = "Item 7.5 | Evidence status and facts"


def rows_for(count):
    return [f"row {n:03d} | resource-{n:03d}" for n in range(1, count + 1)]


def fake_page(rows, page):
    total = max(1, -(-len(rows) // PAGE_ROWS))
    chunk = rows[(page - 1) * PAGE_ROWS : page * PAGE_ROWS]
    body = "\n".join([HEADING, *chunk])
    return (
        f"Page {page} of {total}\n"
        f'<drystone-untrusted nonce="{NONCE}" source="phase_facts">\n{body}\n'
        f'</drystone-untrusted nonce="{NONCE}">'
    )


def fake_reading(counts):
    """Replace the reading tools: item id -> number of rows in its synthetic pages."""

    def register(server, slug, root):
        @server.tool(name="phase_facts", structured_output=False)
        def phase_facts(item_id: str, page: int = 1) -> str:
            return fake_page(rows_for(counts.get(item_id, 0)), page)

    return register


def fetch(monkeypatch, root, slug, count, *, offset=0, item="7.5"):
    monkeypatch.setattr(report_data, "register_reading_tools", fake_reading({item: count}))
    return asyncio.run(item_data_blocks(slug, root, items=[item], row_offset=offset))


def item_rows(blocks):
    """Rows shown by the item data blocks: the lines that start with the row prefix."""
    return [
        line
        for block in blocks
        if block.type == "item_data"
        for line in block.text.split("\n")
        if line.startswith("row ")
    ]


def limits(blocks):
    return [block for block in blocks if block.type == "row_limit"]


@pytest.mark.parametrize("count, shown", [(1, 1), (200, 200), (201, 200), (448, 200)])
def test_an_item_shows_at_most_200_rows(monkeypatch, tmp_path, count, shown):
    slug = saved_project(tmp_path)

    blocks = fetch(monkeypatch, tmp_path, slug, count)

    assert item_rows(blocks) == rows_for(count)[:shown]


@pytest.mark.parametrize("count", [1, 200])
def test_an_item_with_200_or_fewer_rows_has_no_notice(monkeypatch, tmp_path, count):
    slug = saved_project(tmp_path)

    assert limits(fetch(monkeypatch, tmp_path, slug, count)) == []


def test_the_notice_counts_the_shown_rows_and_the_total(monkeypatch, tmp_path):
    slug = saved_project(tmp_path)

    (limit,) = limits(fetch(monkeypatch, tmp_path, slug, 448))

    assert (limit.item, limit.shown, limit.total, limit.start) == ("7.5", 200, 448, 1)


def test_a_cut_page_keeps_its_label_and_heading_and_the_first_rows(monkeypatch, tmp_path):
    slug = saved_project(tmp_path)
    rows = rows_for(448)

    pages = [b for b in fetch(monkeypatch, tmp_path, slug, 448) if b.type == "item_data"]

    assert [(p.page, p.pages) for p in pages] == [(1, 3), (2, 3)]
    assert pages[0].text == "\n".join([HEADING, *rows[:150]])
    assert pages[1].text == "\n".join([HEADING, *rows[150:200]])


def test_rows_beyond_the_cap_are_reached_by_row_offset(monkeypatch, tmp_path):
    slug = saved_project(tmp_path)
    seen = []

    for offset, start, shown in [(0, 1, 200), (200, 201, 200), (400, 401, 48)]:
        blocks = fetch(monkeypatch, tmp_path, slug, 448, offset=offset)
        (limit,) = limits(blocks)
        assert (limit.start, limit.shown, limit.total) == (start, shown, 448)
        seen.extend(item_rows(blocks))

    assert seen == rows_for(448)


@pytest.mark.parametrize("offset", [-1, 100_001])
def test_row_offset_must_be_a_sane_index(monkeypatch, tmp_path, offset):
    slug = saved_project(tmp_path)

    with pytest.raises(ReportError):
        fetch(monkeypatch, tmp_path, slug, 448, offset=offset)


def test_the_cap_is_a_constant_and_not_a_request_argument():
    assert report_data.ROW_CAP == 200
    parameters = set(inspect.signature(item_data_blocks).parameters)
    assert not {"cap", "row_cap", "max_rows", "limit"} & parameters


@pytest.mark.parametrize(
    "language, offset, expected",
    [
        ("en", 0, "showing 200 of 448 rows; the item report has the rest"),
        ("es", 0, "mostrando 200 de 448 filas; el informe del ítem tiene el resto"),
        ("en", 200, "showing 200 of 448 rows, from row 201; the item report has the rest"),
        (
            "es",
            200,
            "mostrando 200 de 448 filas, desde la fila 201; el informe del ítem tiene el resto",
        ),
    ],
)
def test_the_notice_is_localized_and_is_not_agent_text(
    monkeypatch, tmp_path, language, offset, expected
):
    slug = saved_project(tmp_path, language=language)
    blocks = fetch(monkeypatch, tmp_path, slug, 448, offset=offset)

    document = render_report(blocks, ReportHeader("Demo", "2026-12-11", None, language))

    position = document.index(expected)
    opened = document.rfind('<aside class="notice notice-limit">', 0, position)
    assert opened > document.rfind("</aside>", 0, position)
    last_agent_text = document.rfind('<div class="agent-text">', 0, position)
    assert last_agent_text == -1 or document.find("</div>", last_agent_text) < opened
