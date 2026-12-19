"""Bundled reference proposed by default in the framework reference dialog.

Synthetic bundled folders only (ADR 0003): no framework wording is copied here.
"""

import asyncio
import hashlib
import json
from pathlib import Path

import pytest
from mcp.client.client import Client
from mcp.types import ElicitResult, TextContent

from drystone.mcp import framework
from drystone.mcp.i18n import engine_text
from tests.mcp.test_framework_relations import audit

REAL_PHASE_1 = (
    Path(framework.__file__).resolve().parents[2]
    / "frameworks"
    / ("pci-dss-4.0.1-aws/phase-1.json")
)


def reference(text):
    return {
        "framework": "PCI DSS",
        "version": "4.0.1 (AWS adaptation)",
        "controls": [{"id": "synthetic:1", "text": text}],
    }


def bundle(tmp_path, monkeypatch, text="Synthetic bundled control"):
    root = tmp_path / "bundle"
    folder = root / "pci-dss-4.0.1-aws"
    folder.mkdir(parents=True)
    path = folder / "phase-1.json"
    path.write_text(json.dumps(reference(text)))
    monkeypatch.setattr(framework, "FRAMEWORKS_DIR", root)
    return path


def provided(tmp_path, text):
    source = tmp_path / "provided.json"
    source.write_text(
        json.dumps(
            {"framework": "PCI DSS", "version": "4.0.1", "controls": [{"id": "p:1", "text": text}]}
        )
    )
    return source


def call(server, tool, args, answer, seen):
    async def callback(ctx, params):
        seen.append(params)
        return answer(params)

    async def run():
        async with Client(server, mode="legacy", elicitation_callback=callback) as client:
            return await client.call_tool(tool, args)

    result = asyncio.run(run())
    assert not result.is_error, result.content
    return "\n".join(part.text for part in result.content if isinstance(part, TextContent))


def defaults(params):
    return {
        key: value["default"]
        for key, value in params.requested_schema["properties"].items()
        if "default" in value
    }


def accept(content=None):
    return lambda params: ElicitResult(
        action="accept", content=defaults(params) if content is None else content
    )


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stored(directory, phase="phase-1"):
    return json.loads((directory / "framework_references" / f"{phase}.json").read_text())


def test_dialog_proposes_bundled_file_and_accepting_loads_it(tmp_path, monkeypatch):
    path = bundle(tmp_path, monkeypatch)
    directory, server = audit(tmp_path)
    seen = []
    text = call(server, "framework_load", {"phase_id": "phase-1"}, accept(), seen)
    assert seen[0].requested_schema["properties"]["path"]["default"] == str(path)
    assert seen[0].requested_schema["properties"]["decision"]["default"] == "replace"
    assert "bundle/pci-dss-4.0.1-aws/phase-1.json" in seen[0].message
    assert text.startswith(engine_text("framework.loaded", "en"))
    assert stored(directory)["origin"] == "bundled"
    assert stored(directory)["source_hash"] == digest(path)


def test_empty_path_under_replace_loads_the_bundled_reference(tmp_path, monkeypatch):
    bundle(tmp_path, monkeypatch)
    directory, server = audit(tmp_path)
    text = call(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        accept({"decision": "replace", "path": ""}),
        [],
    )
    assert text.startswith(engine_text("framework.loaded", "en"))
    assert stored(directory)["reference"] == reference("Synthetic bundled control")


def test_loaded_bundled_reference_preselects_reuse_without_notice(tmp_path, monkeypatch):
    bundle(tmp_path, monkeypatch)
    directory, server = audit(tmp_path)
    call(server, "framework_load", {"phase_id": "phase-1"}, accept(), [])
    seen = []
    text = call(server, "framework_load", {"phase_id": "phase-1"}, accept(), seen)
    assert seen[0].requested_schema["properties"]["decision"]["default"] == "reuse"
    assert engine_text("framework.bundled_changed", "en") not in seen[0].message
    assert text == engine_text("framework.reused", "en")


@pytest.mark.parametrize("language", ["en", "es"])
def test_changed_bundled_file_is_announced_and_reuse_keeps_the_loaded_copy(
    tmp_path, monkeypatch, language
):
    path = bundle(tmp_path, monkeypatch)
    directory, server = audit(tmp_path, language=language)
    call(server, "framework_load", {"phase_id": "phase-1"}, accept(), [])
    loaded_hash = stored(directory)["source_hash"]
    path.write_text(json.dumps(reference("Synthetic changed control")))
    seen = []
    text = call(server, "framework_load", {"phase_id": "phase-1"}, accept(), seen)
    assert engine_text("framework.bundled_changed", language) in seen[0].message
    assert seen[0].requested_schema["properties"]["decision"]["default"] == "reuse"
    assert text == engine_text("framework.reused", language)
    assert stored(directory)["source_hash"] == loaded_hash
    call(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        accept({"decision": "replace", "path": ""}),
        [],
    )
    assert stored(directory)["source_hash"] == digest(path)


def test_auditor_copy_is_not_announced_as_a_changed_bundle(tmp_path, monkeypatch):
    path = bundle(tmp_path, monkeypatch)
    directory, server = audit(tmp_path)
    source = provided(tmp_path, "Auditor excerpt")
    call(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        accept({"decision": "replace", "path": str(source)}),
        [],
    )
    assert stored(directory)["origin"] == "provided"
    path.write_text(json.dumps(reference("Synthetic changed control")))
    seen = []
    call(server, "framework_load", {"phase_id": "phase-1"}, accept(), seen)
    assert engine_text("framework.bundled_changed", "en") not in seen[0].message


def test_typed_path_overrides_the_proposed_default(tmp_path, monkeypatch):
    bundle(tmp_path, monkeypatch)
    directory, server = audit(tmp_path)
    source = provided(tmp_path, "Auditor excerpt")
    text = call(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        accept({"decision": "replace", "path": str(source)}),
        [],
    )
    assert text.startswith(engine_text("framework.loaded", "en"))
    assert stored(directory)["reference"]["controls"][0]["id"] == "p:1"
    assert stored(directory)["origin"] == "provided"


def test_automatic_review_offers_the_same_default(tmp_path, monkeypatch):
    path = bundle(tmp_path, monkeypatch)
    _, server = audit(tmp_path)
    seen = []
    text = call(server, "automatic_phase_review", {"phase_id": "phase-1"}, accept(), seen)
    assert seen[0].requested_schema["properties"]["path"]["default"] == str(path)
    assert engine_text("framework.loaded", "en") in text


@pytest.mark.parametrize("framework_name", ["PCI DSS v4.0.1", "Other Framework v1"])
def test_without_a_bundled_reference_the_dialog_is_unchanged(tmp_path, monkeypatch, framework_name):
    monkeypatch.setattr(framework, "FRAMEWORKS_DIR", tmp_path / "missing")
    _, server = audit(tmp_path, framework=framework_name)
    seen = []
    call(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        lambda params: ElicitResult(action="cancel"),
        seen,
    )
    props = seen[0].requested_schema["properties"]
    assert "default" not in props["decision"]
    assert props["path"]["default"] == ""
    assert seen[0].message == engine_text(
        "framework.dialog",
        "en",
        schema=framework.dialog_schema(),
        focus_rule=engine_text("framework.focus_rule", "en"),
        existing=engine_text("framework.missing", "en"),
    )


@pytest.mark.skipif(not REAL_PHASE_1.is_file(), reason="installed frameworks folder absent")
def test_shipped_bundled_reference_is_proposed_for_phase_one(tmp_path):
    _, server = audit(tmp_path)
    seen = []
    text = call(server, "framework_load", {"phase_id": "phase-1"}, accept(), seen)
    assert seen[0].requested_schema["properties"]["path"]["default"] == str(REAL_PHASE_1)
    assert "frameworks/pci-dss-4.0.1-aws/phase-1.json" in seen[0].message
    assert text.startswith(engine_text("framework.loaded", "en"))
