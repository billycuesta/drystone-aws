"""Readable tables: built by Drystone from the facts an item page was read from."""

import re

import pytest
from pydantic import ValidationError

from drystone.mcp.reading import _REPORT_PAGE_CAPTURE
from drystone.mcp.server import build_server
from drystone.report.blocks import (
    ReadableNoteBlock,
    ReadableTableBlock,
    ReportError,
    ToneCell,
    parse_blocks,
)
from drystone.report.data import readable_blocks
from drystone.report.readable import generic_tables, readable_tables
from drystone.report.render import ReportHeader, render_report
from tests.mcp.test_phase_four_detail_mode import _phase_four
from tests.mcp.test_reading import call_server_tool, call_tool
from tests.report.test_report_data import role, saved_project


def test_booleans_missing_values_and_nested_keys_are_read_not_printed():
    facts = {
        "x:people": {
            "users": [
                {"name": "a", "mfa": True, "admin": False, "key": {"status": None, "age": 3}},
                {"name": "b", "mfa": False, "admin": True, "key": {"status": "Active"}},
            ]
        }
    }
    (table,) = generic_tables(facts, "en", 200)
    assert table.caption == "People · Users"
    assert table.headers == ("Name", "Mfa", "Admin", "Key · Status", "Key · Age")
    assert table.rows == (("a", "Yes", "No", "—", "3"), ("b", "No", "Yes", "Active", "—"))
    assert table.total == 2


def test_spanish_booleans_and_field_headers():
    facts = {"x:summary": {"ok": True, "count": 2}}
    (table,) = generic_tables(facts, "es", 200)
    assert table.headers == ("Campo", "Valor")
    assert table.rows == (("Correcto", "Sí"), ("Cantidad", "2"))


def test_row_cap_limits_the_rows_but_keeps_the_total():
    facts = {"x:list": {"entries": [{"n": index} for index in range(5)]}}
    (table,) = generic_tables(facts, "en", 2)
    assert table.rows == (("0",), ("1",))
    assert table.total == 5


def test_nothing_to_tabulate_gives_no_table():
    assert generic_tables({"x:text": "plain text", "x:empty": []}, "en", 200) == ()


def test_credential_values_are_masked_in_cells():
    secret = "AKIAIOSFODNN7EXAMPLE"
    (table,) = generic_tables({"x:keys": [{"value": secret}]}, "en", 200)
    assert secret not in table.rows[0][0]


def test_registry_without_a_chosen_view_uses_the_generic_table():
    facts = {"x:summary": {"ok": True}}
    assert readable_tables("4.2", facts, "en", 200) == generic_tables(facts, "en", 200)


def test_the_assistant_cannot_pass_a_readable_table():
    raw = {"type": "readable_table", "item": "5.3", "caption": "x", "headers": ["a"], "rows": []}
    with pytest.raises(ReportError):
        parse_blocks([raw])


def test_readable_blocks_are_a_table_or_a_note_pointing_to_full_data():
    table_blocks = readable_blocks("5.3", {"x:summary": {"ok": True}}, "en")
    assert [type(block) for block in table_blocks] == [ReadableTableBlock]
    assert table_blocks[0].headers == ("Field", "Value")
    (note,) = readable_blocks("5.3", {"x:text": "plain"}, "en")
    assert isinstance(note, ReadableNoteBlock)


def test_table_and_note_render_above_full_item_data_and_escape_text():
    title = parse_blocks([{"type": "title", "text": "5.3 Broad"}])
    table = ReadableTableBlock(
        type="readable_table",
        item="5.3",
        caption="<b>Users</b>",
        headers=("Name",),
        rows=(("<i>a</i>",),),
        total=3,
    )
    page = parse_blocks(
        [{"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": "raw page"}]
    )
    header = ReportHeader(project_name="Demo", date="2026-12-17", snapshot_id=None, language="en")
    html = render_report(
        [*title, table, *page, ReadableNoteBlock(type="readable_note", item="5.3")], header
    )
    assert html.index('class="table readable"') < html.index('class="full-data"')
    assert "&lt;i&gt;a&lt;/i&gt;" in html and "<i>a</i>" not in html
    assert "showing 1 of 3 rows" in html
    assert "No readable table for this item" in html
    assert "default-src 'none'" in html


def test_chat_phase_facts_is_byte_identical_with_the_capture_active(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])

    def read():
        return call_server_tool(
            build_server(slug, base=tmp_path), "phase_facts", item_id="5.3", page=1, detail=True
        )

    plain = read()
    captured: dict = {}
    token = _REPORT_PAGE_CAPTURE.set(captured)
    try:
        with_capture = read()
    finally:
        _REPORT_PAGE_CAPTURE.reset(token)
    assert captured["facts"], "the report capture should hold the item's facts"
    # The untrusted-wrapper nonce is random on every call; everything else must match exactly.
    assert _without_nonce(with_capture) == _without_nonce(plain)


def _without_nonce(text: str) -> str:
    return re.sub(r'nonce="[0-9a-f]{32}"', 'nonce="N"', text)


def test_report_read_captures_structured_facts_for_the_readable_table(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])
    captured: dict = {}
    token = _REPORT_PAGE_CAPTURE.set(captured)
    try:
        call_server_tool(
            build_server(slug, base=tmp_path), "phase_facts", item_id="5.3", page=1, detail=True
        )
    finally:
        _REPORT_PAGE_CAPTURE.reset(token)
    blocks = readable_blocks("5.3", captured["facts"], "en")
    tables = [block for block in blocks if isinstance(block, ReadableTableBlock)]
    assert [table.caption for table in tables] == [
        "Broad permissions · Policies",
        "Broad permissions",
    ]
    assert tables[0].headers[:3] == ("Policy", "Kind", "Owner")
    assert tables[0].rows[0][:2] == ("Inline", "inline")
    assert tables[1].headers == ("Field", "Value")


@pytest.mark.parametrize("item", ["4.2", "4.6"])
def test_phase_four_items_capture_facts_and_chat_output_is_unchanged(tmp_path, item):
    project, _ = _phase_four(tmp_path, "en")
    plain = call_tool(tmp_path, project.slug, "phase_facts", detail=True, item_id=item)
    captured: dict = {}
    token = _REPORT_PAGE_CAPTURE.set(captured)
    try:
        with_capture = call_tool(tmp_path, project.slug, "phase_facts", detail=True, item_id=item)
    finally:
        _REPORT_PAGE_CAPTURE.reset(token)
    assert captured["facts"], f"item {item} should capture its facts from the verified view"
    assert _without_nonce(with_capture) == _without_nonce(plain)


def test_unknown_keys_keep_the_english_fallback_in_spanish():
    (table,) = generic_tables({"x:summary": {"some_new_key": 1}}, "es", 200)
    assert table.headers == ("Campo", "Valor")
    assert table.rows == (("Some new key", "1"),)


def test_toned_cells_render_as_pills_of_their_tone_and_escape_their_text():
    title = parse_blocks([{"type": "title", "text": "4.2 Identities"}])
    table = ReadableTableBlock(
        type="readable_table",
        item="4.2",
        caption="Users",
        headers=("Name", "MFA"),
        rows=(("<i>a</i>", ToneCell(text="<b>No</b>", tone="danger")),),
        total=1,
    )
    header = ReportHeader(project_name="Demo", date="2026-12-17", snapshot_id=None, language="en")
    html = render_report([*title, table], header)
    assert "<td>&lt;i&gt;a&lt;/i&gt;</td>" in html
    assert '<td><span class="pill sev-critical">&lt;b&gt;No&lt;/b&gt;</span></td>' in html
    assert "<b>No</b>" not in html


@pytest.mark.parametrize(
    ("tone", "css"),
    [
        ("danger", "sev-critical"),
        ("warning", "sev-high"),
        ("ok", "sev-low"),
        ("neutral", "sev-info"),
    ],
)
def test_each_tone_uses_an_existing_pill_class(tone, css):
    title = parse_blocks([{"type": "title", "text": "4.2 Identities"}])
    table = ReadableTableBlock(
        type="readable_table",
        item="4.2",
        caption="Users",
        headers=("Name",),
        rows=((ToneCell(text="x", tone=tone),),),
        total=1,
    )
    header = ReportHeader(project_name="Demo", date="2026-12-17", snapshot_id=None, language="en")
    assert f'<span class="pill {css}">x</span>' in render_report([*title, table], header)


def test_a_tone_outside_the_four_is_rejected():
    with pytest.raises(ValidationError):
        ToneCell(text="x", tone="purple")


def test_paths_are_masked_in_cells_like_item_pages():
    path = "/Users/alice/private/client/evidence.json"
    (table,) = generic_tables({"x:keys": [{"file": path}]}, "en", 200)
    assert "/Users/alice" not in table.rows[0][0]


def test_a_privacy_leak_in_a_table_gives_the_note_not_the_table(monkeypatch):
    from drystone.privacy.gate import PrivacyLeakError
    from drystone.report import data

    def leak(*args, **kwargs):
        raise PrivacyLeakError("synthetic")

    monkeypatch.setattr(data, "readable_tables", leak)
    (note,) = readable_blocks("5.3", {"x:summary": {"ok": True}}, "en")
    assert isinstance(note, ReadableNoteBlock)
