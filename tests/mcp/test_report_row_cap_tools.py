"""report_create takes row_offset; the cap is never a tool input and rows are reached by offset."""

import asyncio
import re

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.mcp.server import build_server
from drystone.project.store import project_dir
from drystone.report import data as report_data
from tests.mcp.test_reading import call_server_tool
from tests.mcp.test_report_tools import with_summary
from tests.report.test_report_data import saved_project
from tests.report.test_report_row_cap import fake_reading

CURRENT = {"en": "current", "es": "vigente"}
OUTDATED = {"en": "outdated", "es": "desactualizado"}


@pytest.fixture(params=["en", "es"])
def language(request):
    return request.param


@pytest.fixture
def capped(monkeypatch, tmp_path, language):
    monkeypatch.setattr(report_data, "register_reading_tools", fake_reading({"7.5": 448}))
    return saved_project(tmp_path, language=language)


def create(root, slug, **arguments):
    arguments = with_summary(root, slug, arguments)
    return call_server_tool(build_server(slug, base=root), "report_create", **arguments)


def listing(root, slug):
    return call_server_tool(build_server(slug, base=root), "report_list")


def document_named_in(output, root, slug):
    name = re.search(r"reports/([^\s]+\.html)", output)[1]
    return (project_dir(slug, base=root) / "reports" / name).read_text(encoding="utf-8")


def shown_rows(document):
    return sum(1 for n in range(1, 449) if f"row {n:03d} | " in document)


def test_report_create_takes_row_offset_and_no_cap(tmp_path, capped):
    server = build_server(capped, base=tmp_path)

    async def schema():
        async with Client(InMemoryTransport(server)) as client:
            tools = (await client.list_tools()).tools
            return {tool.name: tool.input_schema for tool in tools}["report_create"]

    properties = set(asyncio.run(schema())["properties"])
    assert "row_offset" in properties
    assert not {"cap", "row_cap", "max_rows", "limit", "max_rows_per_item"} & properties


def test_an_item_over_the_cap_is_written_as_200_rows_and_a_notice(tmp_path, capped):
    out = create(tmp_path, capped, title="Big item", items=["7.5"])

    document = document_named_in(out, tmp_path, capped)

    assert shown_rows(document) == 200
    assert "row 201 | " not in document
    assert "row " not in out  # the model gets a summary, never rows
    assert "448" in document


def test_row_offset_reaches_the_rest_of_the_rows(tmp_path, capped):
    out = create(tmp_path, capped, title="Rest", items=["7.5"], row_offset=200)

    document = document_named_in(out, tmp_path, capped)

    assert shown_rows(document) == 200
    assert "row 200 | " not in document
    assert "row 201 | " in document


def test_a_listed_offset_report_is_current(tmp_path, capped, language):
    create(tmp_path, capped, title="Rest", items=["7.5"], row_offset=200)

    out = listing(tmp_path, capped)

    assert CURRENT[language] in out
    assert OUTDATED[language] not in out


def test_offset_reports_have_disjoint_rows_and_explicit_range_titles(tmp_path, capped, language):
    first = document_named_in(
        create(tmp_path, capped, title="Rows", items=["7.5"]), tmp_path, capped
    )
    second = document_named_in(
        create(tmp_path, capped, title="Rows", items=["7.5"], row_offset=200), tmp_path, capped
    )
    assert all(f"row {n:03d} | " in first for n in range(1, 201))
    assert all(f"row {n:03d} | " not in second for n in range(1, 201))
    assert all(f"row {n:03d} | " in second for n in range(201, 401))
    assert ("Rows 1–200" if language == "en" else "Filas 1–200") in first
    assert ("Rows 201–400" if language == "en" else "Filas 201–400") in second
    for document in (first, second):
        assert '<dl class="meta">' in document
        assert ("Scope" if language == "en" else "Alcance") in document
        assert ("State" if language == "en" else "Estado") in document
        assert "7.5" in document
        assert 'class="notice notice-limit"' in document


def test_offset_past_available_rows_fails_instead_of_repeating_heading(tmp_path, capped):
    out = create(tmp_path, capped, title="Past end", items=["7.5"], row_offset=600)
    assert "reports/" not in out
    assert not list((project_dir(capped, base=tmp_path) / "reports").glob("*.html"))


def test_changing_the_cap_marks_the_report_outdated(monkeypatch, tmp_path, capped, language):
    create(tmp_path, capped, title="Big item", items=["7.5"])
    assert CURRENT[language] in listing(tmp_path, capped)

    monkeypatch.setattr(report_data, "ROW_CAP", 100)

    assert OUTDATED[language] in listing(tmp_path, capped)
