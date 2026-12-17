"""An account dialog nobody answers must not create a project (field test V-01).

The field test saw the client resolve an unanswered dialog as a bare `accept`, about 13 s
later and with no input from the auditor. Creation needs an explicit accept decision and
the displayed reference, which is pre-filled, so these cases create nothing. The same bare
accept is refused on finding_accept, snapshot_regions_confirm and aws_run.
"""

import asyncio

import pytest
from mcp.types import ElicitResult

from drystone.ai.config import AIConfig, save_config
from drystone.cli import actions
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp import test_confirmation_expiry as expiry
from tests.mcp.test_capture_inventory import call_capture
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory
from tests.mcp.test_confirm import (
    AUDITOR_UNAUTHORIZED,
    CONFIRMATION_PROTOCOLS,
    call_text,
    confirmation_client,
)
from tests.mcp.test_confirmation_expiry import EXPIRED, project_tree
from tests.mcp.test_findings import propose
from tests.project.test_project_store import make_project

BARE_ACCEPT = {}
clock = expiry.clock
ready_project = expiry.ready_project


def _account_server(tmp_path, monkeypatch, project):
    save_config(AIConfig(language="en"))
    monkeypatch.setattr(actions, "available_profiles", lambda: ["audit"])
    monkeypatch.setattr(
        "drystone.mcp.creation._verify_profile",
        lambda profile: actions.Identity(
            account_id=project.account_id,
            arn=f"arn:aws:iam::{project.account_id}:role/auditor",
            partition="aws",
        ),
    )
    return build_server(project.slug, base=tmp_path, pending=True, name=project.name)


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_unanswered_account_dialog_then_bare_accept_creates_nothing(
    tmp_path, monkeypatch, protocol
):
    project = make_project(language="en")
    server = _account_server(tmp_path, monkeypatch, project)
    questions = []

    async def bare_accept(_ctx, params):
        questions.append(params.message)
        return ElicitResult(action="accept", content=BARE_ACCEPT)

    result = call_text(
        server, "project_create", {"profile": "audit"}, callback=bare_accept, protocol=protocol
    )

    assert len(questions) == 1
    assert result == AUDITOR_UNAUTHORIZED
    assert not (tmp_path / project.slug).exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_expired_account_dialog_then_bare_accept_creates_nothing(
    tmp_path, monkeypatch, clock, protocol
):
    project = make_project(language="en")
    server = _account_server(tmp_path, monkeypatch, project)

    async def late_bare_accept(_ctx, params):
        clock.now += 60 * 60
        return ElicitResult(action="accept", content=BARE_ACCEPT)

    result = call_text(
        server,
        "project_create",
        {"profile": "audit"},
        callback=late_bare_accept,
        protocol=protocol,
    )

    assert result == EXPIRED["en"]
    assert not (tmp_path / project.slug).exists()


def _call_any(server, tool, arguments, *, callback, protocol):
    """Return the raw result, so a tool error is not mistaken for the check itself."""

    async def call():
        async with confirmation_client(server, protocol, callback=callback) as client:
            return await client.call_tool(tool, arguments)

    return asyncio.run(call())


def _ready_tool(tmp_path, ready_project, tool):
    project = ready_project.model_copy(update={"language": "en"})
    directory = tmp_path / project.slug
    create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)
    assert "Inventory job started" in call_capture(server, "snapshot_inventory")
    start_phase(directory, "phase-1")
    if tool == "finding_accept":
        (directory / "inputs").mkdir()
        (directory / "inputs" / "audit.txt").write_text("Fixture evidence\n")
        args = {"finding_id": propose(directory, "Fixture observation")}
    elif tool == "snapshot_regions_confirm":
        args = {"regions": ["us-west-2"]}
    else:
        args = {"command": "aws s3 ls"}
    return server, directory, args


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_bare_accept_does_not_accept_a_finding(tmp_path, ready_project, fake_inventory, protocol):
    server, directory, args = _ready_tool(tmp_path, ready_project, "finding_accept")
    before = project_tree(directory)

    async def bare_accept(_ctx, _params):
        return ElicitResult(action="accept", content=BARE_ACCEPT)

    _call_any(server, "finding_accept", args, callback=bare_accept, protocol=protocol)
    assert project_tree(directory) == before


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_bare_accept_does_not_confirm_regions(tmp_path, ready_project, fake_inventory, protocol):
    server, directory, args = _ready_tool(tmp_path, ready_project, "snapshot_regions_confirm")
    before = project_tree(directory)

    async def bare_accept(_ctx, _params):
        return ElicitResult(action="accept", content=BARE_ACCEPT)

    _call_any(server, "snapshot_regions_confirm", args, callback=bare_accept, protocol=protocol)
    assert project_tree(directory) == before


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_bare_accept_does_not_start_a_live_read(
    tmp_path, monkeypatch, ready_project, fake_inventory, protocol
):
    server, _directory, args = _ready_tool(tmp_path, ready_project, "aws_run")
    started = []

    def record_read(*call_args, **_kwargs):
        started.append(call_args)
        raise RuntimeError("test stub: no AWS call")

    monkeypatch.setattr("drystone.mcp.live._run_read", record_read)

    async def bare_accept(_ctx, _params):
        return ElicitResult(action="accept", content=BARE_ACCEPT)

    _call_any(server, "aws_run", args, callback=bare_accept, protocol=protocol)
    assert started == []
