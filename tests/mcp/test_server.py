import asyncio
import json
import os
import subprocess
import sys

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters
from mcp.types import TextContent

from drystone.cli.project_snapshot import snapshot_summary
from drystone.collect.base import CollectionContext
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase, summarize_phase
from drystone.project.snapshots import current_snapshot, take_snapshot
from drystone.project.store import ProjectError, create_project, load_project
from tests.mcp.test_auto_items import save_identity_snapshot
from tests.project.test_project_store import make_project
from tests.project.test_snapshots import OneCollector


async def call_status(connection):
    async with connection as client:
        result = await client.call_tool("project_status")
    assert not result.is_error, result.content
    return "\n".join(part.text for part in result.content if isinstance(part, TextContent))


def read_status(slug, base):
    server = build_server(slug, base=base)
    return asyncio.run(call_status(Client(InMemoryTransport(server))))


def test_project_status_reports_saved_scope_snapshot_and_pending_items(tmp_path):
    project = make_project(active_phase="phase-1", regions=("us-east-1", "us-west-2"))
    directory = create_project(project, base=tmp_path)
    saved = load_project(project.slug, base=tmp_path)
    context = CollectionContext(
        session=object(),
        account_id=saved.account_id,
        regions=saved.regions,
        clock=lambda: saved.created_at,
    )
    take_snapshot(directory, context, collectors=(OneCollector(),))
    snapshot_line, warning = snapshot_summary(directory)
    assert warning is None
    summary = summarize_phase(
        saved.active_phase,
        read_logbook(directory),
        directory,
        current_snapshot_view=current_snapshot(directory),
    )
    assert summary.required_open

    status = read_status(saved.slug, tmp_path)

    assert f"Account: {saved.account_id}" in status
    assert f"Regions: {', '.join(saved.regions)}" in status
    assert snapshot_line in status
    assert f"Active phase: {summary.phase_id}" in status
    assert f"Required items pending: {', '.join(summary.required_open)}" in status


def test_server_instructions_fix_the_answer_language_to_the_question(tmp_path):
    project = make_project(language="es")
    create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)

    async def initialize():
        async with Client(InMemoryTransport(server)) as client:
            return client.instructions

    instructions = asyncio.run(initialize())

    assert "language of the user's question" in instructions
    assert "Drystone's own texts" in instructions


def test_project_status_labels_later_evidence_in_english_for_a_spanish_project(
    tmp_path, monkeypatch
):
    project = make_project(name="Revisión de inventario", language="es")
    create_project(project, base=tmp_path)
    monkeypatch.setattr(
        "drystone.mcp.server.phases_with_later_evidence", lambda *args, **kwargs: ("phase-1",)
    )

    status = read_status(project.slug, tmp_path)

    assert "Phases with later evidence: phase-1" in status
    assert f"Project: {project.name}" in status


def test_project_status_masks_planted_credential(tmp_path):
    secret = "AKIAIOSFODNN7EXAMPLE"
    project = make_project(name=f"Synthetic audit {secret}")
    create_project(project, base=tmp_path)

    status = read_status(project.slug, tmp_path)

    assert secret not in status
    assert "Project: Synthetic audit <secret:" in status


def test_project_status_preserves_account_identifiers_in_display_fields(tmp_path):
    project = make_project()
    other = "210987654321"
    snapshot = f"{project.account_id}-{project.created_at:%Y%m%dT%H%M%S%fZ}"
    token = f"[[evidence:{snapshot}/inventory/regions@global]]"
    project = project.model_copy(
        update={"name": f"Audit {project.account_id} peer {other} {token}"}
    )
    create_project(project, base=tmp_path)

    status = read_status(project.slug, tmp_path)

    assert f"Account: {project.account_id}" in status
    assert (
        f"Project: Audit {project.account_id} peer external account A "
        f"((evidence:{snapshot} ∕ inventory/regions @ global))" in status
    )


@pytest.mark.parametrize("phase_id", [None, "phase-1"], ids=["neutral", "active"])
def test_build_server_writes_ui_state_before_any_tool_call(tmp_path, phase_id):
    project = make_project(active_phase=phase_id)
    directory = create_project(project, base=tmp_path)
    if phase_id is not None:
        start_phase(directory, phase_id)
        save_identity_snapshot(directory, project)

    build_server(project.slug, base=tmp_path)

    state_file = directory / "mcp" / "ui_state.json"
    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert state["project"]["name"] == project.name
    if phase_id is None:
        assert state["phase"] is None
    else:
        phase = state["phase"]
        assert (phase["id"], phase["status"], phase["resolved"]) == (phase_id, "in_progress", 1)


def test_build_server_refuses_missing_project(tmp_path):
    with pytest.raises(ProjectError, match="Project 'missing' is unavailable"):
        build_server("missing", base=tmp_path)


def test_mcp_cli_refuses_missing_project():
    completed = subprocess.run(
        [sys.executable, "-m", "drystone", "mcp", "--project", "missing"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert completed.returncode != 0
    assert "Project 'missing' is unavailable" in completed.stderr
    assert completed.stdout == ""


def test_mcp_cli_serves_project_status_over_stdio():
    project = make_project()
    create_project(project)
    server = StdioServerParameters(
        command=sys.executable,
        args=["-B", "-m", "drystone", "mcp", "--project", project.slug],
        env={key: os.environ[key] for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")},
    )

    status = asyncio.run(call_status(Client(server, mode="legacy", read_timeout_seconds=10)))

    assert f"Account: {project.account_id}" in status


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("project_status", {}),
        ("phase_start", {"phase_id": "phase-1"}),
        ("phase_status", {"phase_id": "phase-1"}),
        ("phase_facts", {}),
        ("read_evidence", {"path": "example.json"}),
        ("finding_accept", {"finding_id": "H-1"}),
        ("phase_close", {}),
        ("phase_reopen", {"phase_id": "phase-1"}),
    ],
)
def test_pending_server_defers_project_tools_until_creation(tmp_path, tool, arguments):
    server = build_server("missing", base=tmp_path, pending=True)

    async def call():
        async with Client(InMemoryTransport(server), mode="legacy") as client:
            return await client.call_tool(tool, arguments)

    result = asyncio.run(call())

    assert not result.is_error, result.content
    assert [part.text for part in result.content] == ["Project not created yet; use project_create"]
    assert not (tmp_path / "missing").exists()


def test_pending_server_refuses_an_invalid_slug(tmp_path):
    with pytest.raises(ProjectError, match="invalid project slug"):
        build_server("../outside", base=tmp_path, pending=True)


def test_mcp_cli_serves_pending_project_status_over_stdio(tmp_path):
    server = StdioServerParameters(
        command=sys.executable,
        args=[
            "-B",
            "-m",
            "drystone",
            "mcp",
            "--project",
            "missing",
            "--projects-dir",
            str(tmp_path),
            "--pending",
        ],
        env={key: os.environ[key] for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME")},
    )

    status = asyncio.run(call_status(Client(server, mode="legacy", read_timeout_seconds=10)))

    assert status == "Project not created yet; use project_create"
