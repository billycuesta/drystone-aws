import os

import pytest
from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp.capture.jobs import JobStore
from drystone.project.store import load_project, save_project
from tests.cli.snapshot_support import FakeSession
from tests.mcp.test_capture_inventory import call_capture, capture_server
from tests.mcp.test_capture_inventory import capture_project as capture_project
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory
from tests.mcp.test_confirm import (
    AUDITOR_CANCELLED,
    AUDITOR_REFUSAL,
    CONFIRMATION_PROTOCOLS,
    authorize,
    call_text,
)


class ValidationSession(FakeSession):
    def __init__(self):
        super().__init__()
        self.validations = []

    def get_available_regions(self, service, partition_name="aws"):
        self.validations.append((service, partition_name))
        return [*super().get_available_regions(service, partition_name), "ap-east-1"]


@pytest.fixture
def awaiting(request, capture_project, fake_inventory):
    project, directory = capture_project
    project = project.model_copy(update={"language": getattr(request, "param", "es")})
    save_project(project.slug, project, base=directory.parent)
    session = ValidationSession()
    server = capture_server(project, directory.parent, session, lambda *_: None)
    assert "Inventory job started" in call_capture(server, "snapshot_inventory")
    return server, session, project, directory


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("argument", "edit", "initial", "selected"),
    [
        (None, {}, "us-east-1", "us-east-1"),
        (["us-west-2"], {"regions": "us-east-1, us-west-2"}, "us-west-2", "us-east-1, us-west-2"),
    ],
)
@pytest.mark.parametrize("awaiting", ["en", "es"], indirect=True)
def test_acceptance_records_and_saves_only_the_auditors_regions(
    awaiting, protocol, argument, edit, initial, selected
):
    server, session, project, directory = awaiting
    prompts = []

    async def accept(ctx, params):
        prompts.append(params.message)
        field = params.requested_schema["properties"]["regions"]
        assert field["default"] == initial
        if project.language == "en":
            assert field["description"] == "Comma-separated AWS regions"
            assert field["title"] == "Regions"
        else:
            assert field["description"] == "Regiones de AWS separadas por comas"
            assert field["title"] == "Regiones"
        # Even the proposed regions are not persisted until the callback accepts.
        assert [entry.type for entry in read_logbook(directory).entries] == ["snapshot_collected"]
        assert not session.validations
        return authorize(params.message, **edit)

    response = call_text(
        server,
        "snapshot_regions_confirm",
        {"regions": argument},
        protocol=protocol,
        callback=accept,
    )
    assert response == "Confirmed region scope was recorded and saved."
    [message] = prompts
    instruction, proposal, reason, selection, reference = message.splitlines()
    if project.language == "en":
        assert instruction == "Confirm the inventory's regional scope or edit the list."
        assert proposal == 'Proposed regions: "us-east-1"'
        assert reason == "  us-east-1: resources: 1 (EC2 instances); previously confirmed"
        assert selection == f'Selection: "{initial}"'
        assert reference.startswith("Reference: ")
    else:
        assert instruction == "Confirma el alcance regional del inventario o edita la lista."
        assert proposal == 'Regiones propuestas: "us-east-1"'
        assert reason == "  us-east-1: recursos: 1 (instancias de EC2); confirmada previamente"
        assert selection == f'Selección: "{initial}"'
        assert reference.startswith("Referencia: ")
    _, scope = read_logbook(directory).entries
    assert scope.type == "scope_decision"
    assert scope.origin == "auditor" and scope.confirmed_by_auditor
    assert f"Confirmed regions: {selected}." in scope.text
    assert load_project(project.slug, base=directory.parent).regions == tuple(selected.split(", "))
    assert session.validations == [("ec2", "aws")]
    assert "Status: completed" in call_capture(server, "snapshot_status")


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("edit", ["ap-east-1", "us-east-9", "AKIAIOSFODNN7EXAMPLE"])
def test_invalid_edits_leave_the_proposal_pending(awaiting, protocol, edit):
    server, _, project, directory = awaiting
    before = read_logbook(directory)
    store = JobStore(directory)
    job = store.latest()

    async def accept(ctx, params):
        return authorize(params.message, regions=edit)

    response = call_text(server, "snapshot_regions_confirm", protocol=protocol, callback=accept)
    assert (
        "not enabled" in response if edit == "ap-east-1" else "Invalid region selection" in response
    )
    assert "AKIAIOSFODNN7EXAMPLE" not in response
    assert read_logbook(directory) == before
    assert load_project(project.slug, base=directory.parent) == project
    assert store.latest() == job


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("action", ["decline", "cancel", "unsupported"])
@pytest.mark.parametrize("awaiting", ["en", "es"], indirect=True)
def test_non_acceptance_changes_nothing(awaiting, protocol, action):
    server, session, project, directory = awaiting
    before = read_logbook(directory)
    store = JobStore(directory)
    job = store.latest()

    async def respond(ctx, params):
        return ElicitResult(action=action)

    response = call_text(
        server,
        "snapshot_regions_confirm",
        {"regions": ["us-west-2"]},
        protocol=protocol,
        callback=None if action == "unsupported" else respond,
    )
    expected = {"decline": AUDITOR_REFUSAL, "cancel": AUDITOR_CANCELLED}.get(
        action, "requires auditor confirmation"
    )
    assert response == expected
    assert not session.validations
    assert read_logbook(directory) == before
    assert load_project(project.slug, base=directory.parent) == project
    assert store.latest() == job


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_an_answer_cannot_confirm_a_newer_inventory(awaiting, protocol):
    server, session, project, directory = awaiting
    store = JobStore(directory)
    before = read_logbook(directory)
    original = store.latest()
    prompts = []

    async def replace_then_accept(ctx, params):
        prompts.append(params.message)
        with store.locked():
            replacement = store.create("inventory", pid=os.getpid())
            store.finish(replacement.id, "awaiting_regions", result=original.result)
        return authorize(params.message, regions="us-west-2")

    response = call_text(
        server, "snapshot_regions_confirm", protocol=protocol, callback=replace_then_accept
    )
    assert response == "Inventory or scope changed; request confirmation again."
    assert len(prompts) == 1
    assert not session.validations
    assert read_logbook(directory) == before
    assert load_project(project.slug, base=directory.parent) == project
    assert store.latest().status == "awaiting_regions"
    assert store.read(original.id) == original


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_not_awaiting_needs_no_elicitation(capture_project, protocol):
    project, directory = capture_project
    session = ValidationSession()
    server = capture_server(project, directory.parent, session, lambda *_: None)
    assert call_text(server, "snapshot_regions_confirm", protocol=protocol) == (
        "No inventory is awaiting region confirmation."
    )
    assert not session.calls
    assert not (directory / "mcp" / "jobs").exists()
