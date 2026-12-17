"""report_create with several phases, all phases and phase-tagged blocks, through the MCP client."""

import asyncio
import json

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase_title, list_phases
from drystone.project.store import load_project
from tests.mcp.test_report_tools import create, executive, reports
from tests.report.test_report_data import saved_project
from tests.report.test_report_highlights import threshold_project

REFUSED = {"en": "several phases", "es": "varias fases"}


@pytest.fixture(params=["en", "es"])
def language(request):
    return request.param


def sidecar_of(tmp_path, slug):
    (file,) = reports(tmp_path, slug).glob("*.html")
    return file, json.loads(file.with_suffix(".json").read_text(encoding="utf-8"))


def test_the_tool_schema_exposes_phases_and_all_phases(tmp_path):
    slug = saved_project(tmp_path)
    server = build_server(slug, base=tmp_path)

    async def schema():
        async with Client(InMemoryTransport(server)) as client:
            tools = (await client.list_tools()).tools
            return {t.name: t.input_schema for t in tools}["report_create"]

    properties = asyncio.run(schema())["properties"]
    assert {"phases", "all_phases"} <= set(properties)


def test_several_phases_return_only_a_summary(tmp_path, language):
    slug = saved_project(tmp_path, language=language)

    out = create(tmp_path, slug, title="Phases", phases=["phase-7", "phase-4"])

    file, sidecar = sidecar_of(tmp_path, slug)
    assert sidecar["scope"]["phases"] == ["phase-4", "phase-7"]
    assert file.name in out
    assert "<" not in out
    assert len(out.splitlines()) < 15


def test_all_phases_through_the_tool(tmp_path):
    slug = saved_project(tmp_path)

    create(tmp_path, slug, title="All", all_phases=True)

    _, sidecar = sidecar_of(tmp_path, slug)
    assert sidecar["scope"]["phases"] == [p.id for p in list_phases() if p.available]


def test_full_with_several_phases_is_refused_with_a_localized_error(tmp_path, language):
    slug = saved_project(tmp_path, language=language)

    out = create(tmp_path, slug, title="Phases", phases=["phase-4", "phase-7"], detail="full")

    assert REFUSED[language] in out
    assert not list(reports(tmp_path, slug).glob("*.html"))


def test_phase_tagged_block_reaches_its_phase(tmp_path):
    slug = threshold_project(tmp_path)
    phases = ["phase-4", "phase-7"]

    create(
        tmp_path,
        slug,
        title="Phases",
        phases=phases,
        free_blocks=[
            executive(tmp_path, slug, "TOOL-GENERAL", arguments={"phases": phases}),
            {"phase": "phase-4", "block": {"type": "paragraph", "text": "TOOL-PHASE-FOUR"}},
        ],
    )

    file, _ = sidecar_of(tmp_path, slug)
    html = file.read_text(encoding="utf-8")
    title = f"phase-4 {get_phase_title('phase-4', 'en')}"
    assert html.index("TOOL-GENERAL") < html.index(title) < html.index("TOOL-PHASE-FOUR")


def test_masking_through_the_tool_leaves_no_account_id(tmp_path):
    slug = saved_project(tmp_path)
    own = load_project(slug, base=tmp_path).account_id

    out = create(
        tmp_path,
        slug,
        title=f"Review {own}",
        phases=["phase-4", "phase-7"],
        mask_accounts=True,
        free_blocks=[executive(tmp_path, slug, f"Account {own}")],
    )

    file, sidecar = sidecar_of(tmp_path, slug)
    assert own not in file.read_text(encoding="utf-8")
    assert own not in file.with_suffix(".json").read_text(encoding="utf-8")
    assert own not in out
    assert json.loads(json.dumps(sidecar))["masked"] is True
