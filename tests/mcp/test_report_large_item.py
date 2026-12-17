"""Large report requests fail early rather than silently traversing hundreds of pages."""

import asyncio
import re

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.mcp import reading
from drystone.mcp.server import build_server
from drystone.report import data as report_data
from tests.mcp.test_data_store_inventory import (
    EAST,
    LOCATIONS,
    buckets,
    regional,
    regions,
    review,
    saved,
)
from tests.mcp.test_reading import AUTH, entry
from tests.mcp.test_report_tools import with_summary
from tests.mcp.test_workload_code_changes import editor, statement
from tests.report.test_report_data import saved_project
from tests.report.test_report_row_cap import fake_reading


@pytest.mark.parametrize("language, phrase", [("en", "filter"), ("es", "filtro")])
def test_large_report_fails_fast_with_advice_and_no_file(monkeypatch, tmp_path, language, phrase):
    slug = saved_project(tmp_path, language=language)
    calls = []
    register = fake_reading({"7.5": 3000})

    def counted(server, slug, root):
        register(server, slug, root)
        original = server.call_tool

        async def call(name, arguments):
            calls.append(arguments["page"])
            return await original(name, arguments)

        server.call_tool = call

    monkeypatch.setattr(report_data, "register_reading_tools", counted)

    async def run():
        async with Client(InMemoryTransport(build_server(slug, base=tmp_path))) as client:
            request = with_summary(tmp_path, slug, {"title": "Large", "items": ["7.5"]})
            return await client.call_tool("report_create", request)

    result = asyncio.run(run())
    assert phrase in str(result).lower()
    assert len(calls) <= 2
    assert not list(tmp_path.rglob("*.html"))


def test_real_saved_item_facts_are_computed_once_for_all_report_pages(monkeypatch, tmp_path):
    names = [f"synthetic-store-{i:03d}" for i in range(3)]
    users = [
        editor(f"synthetic-reader-{i:03d}", statement("s3:GetObject", "arn:aws:s3:::*"))
        for i in range(4)
    ]
    full = [
        saved(
            LOCATIONS,
            "global",
            [{"Name": name, "Region": EAST, "RegionStatus": "collected"} for name in names],
            "s3:ListAllMyBuckets",
        ),
        entry(
            AUTH,
            "global",
            {"UserDetailList": users, "RoleDetailList": [], "GroupDetailList": [], "Policies": []},
        ),
    ]
    review(tmp_path, "en", [regions(EAST), buckets(*names), *regional(EAST)], full=full)
    slug = next(path.name for path in tmp_path.iterdir() if path.is_dir())
    calls = []
    original = reading._workload_code_change_review

    def counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)

    request = with_summary(tmp_path, slug, {"title": "Real item", "items": ["7.5"]})
    monkeypatch.setattr(reading, "_workload_code_change_review", counted)

    async def run():
        async with Client(InMemoryTransport(build_server(slug, base=tmp_path))) as client:
            return await client.call_tool("report_create", request)

    result = asyncio.run(run())
    assert "reports/" in result.content[0].text
    assert len(calls) == 1
    assert int(re.search(r"item_data (\d+)", result.content[0].text)[1]) > 1


def test_second_large_item_uses_the_same_report_private_cache(monkeypatch, tmp_path):
    names = [f"synthetic-store-{i:03d}" for i in range(60)]
    review(
        tmp_path,
        "en",
        [regions(EAST), buckets(*names), *regional(EAST)],
        full=[
            saved(
                LOCATIONS,
                "global",
                [{"Name": name, "Region": EAST, "RegionStatus": "collected"} for name in names],
                "s3:ListAllMyBuckets",
            )
        ],
    )
    slug = next(path.name for path in tmp_path.iterdir() if path.is_dir())
    calls = []
    original = reading.data_store_inventory

    def counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)

    request = with_summary(tmp_path, slug, {"title": "Inventory", "items": ["7.1"]})
    monkeypatch.setattr(reading, "data_store_inventory", counted)

    async def run():
        async with Client(InMemoryTransport(build_server(slug, base=tmp_path))) as client:
            return await client.call_tool("report_create", request)

    result = asyncio.run(run())
    assert "reports/" in result.content[0].text
    assert int(re.search(r"item_data (\d+)", result.content[0].text)[1]) > 1
    assert len(calls) == 1


def test_report_emits_one_progress_notification_per_page(monkeypatch, tmp_path):
    slug = saved_project(tmp_path)
    monkeypatch.setattr(report_data, "register_reading_tools", fake_reading({"7.5": 448}))
    updates = []

    async def on_progress(progress, total, message):
        updates.append((progress, total, message))

    async def run():
        async with Client(InMemoryTransport(build_server(slug, base=tmp_path))) as client:
            return await client.call_tool(
                "report_create",
                with_summary(tmp_path, slug, {"title": "Paginated", "items": ["7.5"]}),
                progress_callback=on_progress,
            )

    result = asyncio.run(run())
    assert "reports/" in result.content[0].text
    assert [(progress, total) for progress, total, _ in updates] == [(1, 3), (2, 3), (3, 3)]
