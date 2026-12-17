"""The report_create tool description states the free block shapes the model must send."""

import asyncio
import json

from drystone.mcp.server import build_server
from tests.report.test_report_data import role, saved_project


def report_create_description(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])
    server = build_server(slug, base=tmp_path)

    async def tools():
        return await server.list_tools()

    (tool,) = [t for t in asyncio.run(tools()) if t.name == "report_create"]
    return tool


def test_free_block_shapes_are_in_the_tool_description(tmp_path):
    description = report_create_description(tmp_path).description
    assert '{"type": "paragraph", "text"' in description
    assert '{"type": "notice", "level": "info" | "warning" | "limit", "text"' in description
    assert '{"type": "limits", "items"' in description
    assert '{"type": "evidence", "items"' in description
    assert "rejects the whole report" in description


def test_free_block_field_describes_the_same_shapes(tmp_path):
    schema = json.dumps(report_create_description(tmp_path).input_schema)
    assert "no other keys" in schema


def _tool_description(tmp_path, name):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])
    server = build_server(slug, base=tmp_path)

    async def tools():
        return await server.list_tools()

    (tool,) = [t for t in asyncio.run(tools()) if t.name == name]
    return " ".join(tool.description.split())


def test_closing_gives_the_risk_judgement_and_never_the_draft_status(tmp_path):
    description = _tool_description(tmp_path, "report_create")
    assert "The closing gives the overall risk judgement and how the recommended measures" in (
        description
    )
    assert "can reduce it, as in" in description
    assert "It never says that the report is a draft or that it is not a compliance verdict" in (
        description
    )


def test_report_highlights_states_the_same_closing_rule_and_the_proposal_rule(tmp_path):
    description = _tool_description(tmp_path, "report_highlights")
    assert "it never states that the report is a draft or a compliance verdict" in description
    assert "Every provisional proposal of medium severity or higher must be named" in description


def test_medium_proposals_are_named_in_the_create_description(tmp_path):
    description = _tool_description(tmp_path, "report_create")
    assert "A provisional proposal of medium severity or higher must also be named" in description
