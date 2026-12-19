"""Framework reference names and versions match the project framework (ticket 01).

Synthetic text only (ADR 0003); the shipped adapted references are loaded from frameworks/.
"""

import asyncio
import json
from pathlib import Path

import pytest
from mcp.client.client import Client
from mcp.types import ElicitResult, TextContent

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.project.test_project_store import make_project

SHIPPED = Path(__file__).resolve().parents[2] / "frameworks" / "pci-dss-4.0.1-aws"


def call(server, name, args, callback):
    async def run():
        async with Client(server, mode="legacy", elicitation_callback=callback) as client:
            return await client.call_tool(name, args)

    result = asyncio.run(run())
    assert not result.is_error, result.content
    return "\n".join(part.text for part in result.content if isinstance(part, TextContent))


def fixture(tmp_path):
    create_project(make_project(slug="sample", framework="PCI DSS v4.0.1"), base=tmp_path)
    return build_server("sample", base=tmp_path)


def answer(source, mismatch, messages):
    async def reply(ctx, params):
        messages.append(params.message)
        if "differs" in params.message:
            return ElicitResult(action="accept", content={"decision": mismatch})
        return ElicitResult(action="accept", content={"decision": "replace", "path": str(source)})

    return reply


def reference(tmp_path, framework, version):
    source = tmp_path / "excerpt.json"
    source.write_text(
        json.dumps(
            {
                "framework": framework,
                "version": version,
                "controls": [{"id": "synthetic:1", "text": "Synthetic frobnication required"}],
            }
        )
    )
    return source


@pytest.mark.parametrize(
    "framework,version",
    [
        ("PCI DSS", "4.0.1 (AWS adaptation)"),
        ("PCI DSS", "4.0.1"),
        ("PCI DSS", "v4.0.1"),
        ("pci dss", "V4.0.1 (synthetic qualifier)"),
        ("PCI  DSS", "4.0.1"),
    ],
)
def test_matching_name_and_version_load_without_dialog(tmp_path, framework, version):
    server = fixture(tmp_path)
    source = reference(tmp_path, framework, version)
    messages = []
    result = call(
        server, "framework_load", {"phase_id": "phase-1"}, answer(source, "decline", messages)
    )
    assert "loaded" in result.lower()
    assert not any("differs" in message for message in messages)
    assert len(messages) == 1


@pytest.mark.parametrize(
    "framework,version",
    [
        ("PCI DSS", "3.2.1"),
        ("PCI DSS", "4.0.2 (AWS adaptation)"),
        ("ISO 27001", "4.0.1"),
        ("ISO 27001", "2022"),
    ],
)
def test_different_framework_or_version_still_asks(tmp_path, framework, version):
    server = fixture(tmp_path)
    source = reference(tmp_path, framework, version)
    messages = []
    result = call(
        server, "framework_load", {"phase_id": "phase-1"}, answer(source, "decline", messages)
    )
    assert "without" in result.lower()
    assert len(messages) == 2 and "differs" in messages[1]


def test_shipped_references_match_the_project_framework(tmp_path):
    if not SHIPPED.parent.is_dir():
        pytest.skip("release tree ships without adapted framework controls")
    server = fixture(tmp_path)
    phases = sorted(SHIPPED.glob("phase-*.json"))
    assert len(phases) == 9
    for phase in phases:
        messages = []
        result = call(
            server,
            "framework_load",
            {"phase_id": phase.stem},
            answer(phase, "decline", messages),
        )
        assert "loaded" in result.lower(), (phase.name, result)
        assert not any("differs" in message for message in messages), phase.name
