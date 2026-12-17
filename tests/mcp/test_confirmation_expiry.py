import asyncio
from dataclasses import dataclass
from pathlib import Path

import pytest
from mcp.server import request_state
from mcp.shared.exceptions import MCPError
from mcp.types import ElicitResult, InputRequiredResult
from mcp_types import INVALID_PARAMS

from drystone.ai.config import AIConfig, save_config
from drystone.cli import actions
from drystone.mcp import confirm
from drystone.mcp.capture import register_capture_tools
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.cli.snapshot_support import FakeSession
from tests.mcp.test_capture_inventory import call_capture
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory
from tests.mcp.test_confirm import CONFIRMATION_PROTOCOLS, authorize, call_text, confirmation_client
from tests.mcp.test_findings import propose
from tests.project.test_project_store import make_project

EXPIRED = {
    "en": (
        "The confirmation expired without a reply. Nothing was changed. Request the action again."
    ),
    "es": "La confirmación caducó sin respuesta. No se cambió nada. Vuelve a solicitar la acción.",
}


@dataclass
class Clock:
    now: float = 10_000.0

    def time(self):
        return self.now

    def monotonic(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(request_state, "time", clock)
    monkeypatch.setattr(confirm, "time", clock, raising=False)
    return clock


# Derived presentation cache, rebuilt from the project on every refresh: not project state.
DERIVED_UI_STATE = Path("mcp/ui_state.json")


def project_tree(directory):
    # Include every logbook, project and snapshot byte, and detect new files/directories.
    # The only exclusion is the derived UI-state cache.
    return {
        path.relative_to(directory): None if path.is_dir() else path.read_bytes()
        for path in directory.rglob("*")
        if path.relative_to(directory) != DERIVED_UI_STATE
    }


@pytest.fixture
def ready_project(tmp_path, monkeypatch, fake_inventory):
    project = make_project(active_phase="phase-1", language="es", regions=("us-east-1",))

    def capture(server, slug, root):
        register_capture_tools(
            server, slug, root, session_factory=lambda _: FakeSession(), runner=lambda *_: None
        )

    monkeypatch.setattr("drystone.mcp.server.register_capture_tools", capture)
    return project


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    "tool",
    [
        "phase_close",
        "finding_accept",
        "finding_edit",
        "snapshot_regions_confirm",
        "aws_run",
        "project_create",
    ],
)
def test_expired_confirmation_changes_nothing(
    tmp_path, monkeypatch, clock, ready_project, language, protocol, tool
):
    project = ready_project.model_copy(update={"language": language})
    directory = tmp_path / project.slug
    content = {}
    if tool == "project_create":
        save_config(AIConfig(language=language))
        monkeypatch.setattr(actions, "available_profiles", lambda: ["audit"])
        verified = []

        def verify(profile):
            verified.append(profile)
            return actions.Identity(
                account_id=project.account_id,
                arn=f"arn:aws:iam::{project.account_id}:role/auditor",
                partition="aws",
            )

        monkeypatch.setattr("drystone.mcp.creation._verify_profile", verify)
        server = build_server(project.slug, base=tmp_path, pending=True, name=project.name)
        args = {"profile": "audit"}
    else:
        create_project(project, base=tmp_path)
        server = build_server(project.slug, base=tmp_path)
        assert "Inventory job started" in call_capture(server, "snapshot_inventory")
        start_phase(directory, "phase-1")
        if tool == "phase_close":
            args = {}
            content = {"decision": "Cerrar"}
        elif tool in {"finding_accept", "finding_edit"}:
            (directory / "inputs").mkdir()
            (directory / "inputs" / "audit.txt").write_text("Fixture evidence\n")
            args = {"finding_id": propose(directory, "Fixture observation")}
            if tool == "finding_edit":

                async def accept(_ctx, params):
                    return authorize(params.message)

                assert "accepted" in call_text(server, "finding_accept", args, callback=accept)
                args["title"] = "Updated observation"
        elif tool == "snapshot_regions_confirm":
            args = {"regions": ["us-west-2"]}
        else:
            args = {"command": "aws s3 ls"}

            def unexpected(*_args, **_kwargs):
                pytest.fail("An expired confirmation started a live read")

            monkeypatch.setattr("drystone.mcp.live._run_read", unexpected)

    before = project_tree(directory)
    questions = []

    async def answer(_ctx, params):
        questions.append(params.message)
        clock.now += 60 * 60
        return ElicitResult(action="accept", content=content)

    result = call_text(server, tool, args, callback=answer, protocol=protocol)
    assert len(questions) == 1
    assert project_tree(directory) == before
    if tool == "project_create":
        assert verified == ["audit"]
        assert not directory.exists()
    assert result == EXPIRED[language]


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_confirmation_still_works_just_before_an_hour(tmp_path, clock, protocol):
    project = make_project(active_phase="phase-1", language="en")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)

    async def answer(_ctx, _params):
        clock.now += 60 * 60 - 1
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    assert "phase-1 closed" in call_text(server, "phase_close", callback=answer, protocol=protocol)


@pytest.mark.parametrize("age", [0, 60 * 60])
@pytest.mark.parametrize("invalid", ["tampered", "foreign", "changed_arguments"])
def test_invalid_state_does_not_get_expiry_advice(tmp_path, clock, age, invalid):
    project = make_project(active_phase="phase-1", language="en")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    receiver = build_server(project.slug, base=tmp_path) if invalid == "foreign" else server
    before = project_tree(directory)

    async def unexpected(_ctx, _params):
        pytest.fail("A rejected request must not open another dialog")

    async def reply():
        async with (
            confirmation_client(server, "2026-07-28", callback=unexpected) as issuer,
            confirmation_client(receiver, "2026-07-28", callback=unexpected) as client,
        ):
            pending = await issuer.session.call_tool("phase_close", {}, allow_input_required=True)
            assert isinstance(pending, InputRequiredResult)
            (key,) = pending.input_requests
            state = pending.request_state
            assert state is not None
            args = {}
            if invalid == "changed_arguments":
                args = {"phase_id": "phase-1"}
            elif invalid == "tampered":
                index = len(state) - 5
                state = state[:index] + ("A" if state[index] != "A" else "B") + state[index + 1 :]
            clock.now += age
            with pytest.raises(MCPError) as failure:
                await client.session.call_tool(
                    "phase_close",
                    args,
                    request_state=state,
                    input_responses={
                        key: ElicitResult(action="accept", content={"decision": "Cerrar"})
                    },
                )
            return failure.value

    error = asyncio.run(reply())
    assert project_tree(directory) == before
    assert error.code == INVALID_PARAMS
    assert error.data == {"reason": "invalid_request_state"}
    assert error.message == "Invalid confirmation state."
