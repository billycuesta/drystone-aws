"""Automatic phase review continuation at the MCP and saved UI seams."""

import asyncio

import pytest
from mcp.client.client import Client
from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.mcp.ui_state import build_ui_state
from drystone.phases.loader import get_phase
from drystone.phases.progress import close_phase, record_resolution, start_phase, summarize_phase
from drystone.project.store import create_project
from tests.mcp.test_confirm import call_text
from tests.mcp.test_reading import save_full_snapshot
from tests.project.test_project_store import make_project


def propose(server, item, *, basis="limitation", reason="Not in collected evidence"):
    return call_text(
        server,
        "review_item_propose",
        {
            "phase_id": "phase-1",
            "item_id": item,
            "basis": basis,
            "reason": reason,
        },
    )


def propose_invalid(server, basis):
    async def call():
        async with Client(server, mode="legacy") as client:
            return await client.call_tool(
                "review_item_propose",
                {
                    "phase_id": "phase-1",
                    "item_id": "1.1",
                    "basis": basis,
                    "reason": "Assistant claim",
                },
            )

    return asyncio.run(call())


def audit(tmp_path, *, language="en", imported=False):
    project = make_project(language=language, imported=imported)
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    # Proposals exist only inside an automatic phase review: open an items-only run.
    call_text(
        server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=_decline_reference
    )
    return directory, server


async def _decline_reference(ctx, params):
    return ElicitResult(action="cancel")


def test_interruption_resumes_from_first_unproposed_and_auditor_work_is_immutable(tmp_path):
    directory, server = audit(tmp_path)
    propose(server, "1.1")
    before = read_logbook(directory).entries
    assert "already proposed" in propose(server, "1.1")  # Refusal, not an overwrite.
    assert read_logbook(directory).entries == before
    record_resolution(directory, "phase-1", "1.2", basis="limitation", reason="Auditor reason")
    before = read_logbook(directory).entries
    assert "already addressed" in propose(server, "1.2")
    assert read_logbook(directory).entries == before
    resumed = build_server(directory.name, base=tmp_path)
    procedure = call_text(resumed, "automatic_phase_review", {"phase_id": "phase-1"})
    assert procedure.split("Pending items:", 1)[1].splitlines()[0].strip().startswith("1.3")
    assert "1.1" not in procedure.split("Pending items:", 1)[1].splitlines()[0]


@pytest.mark.parametrize("language", ["en", "es"])
def test_imported_review_has_no_aws_session_and_localizes_procedure_and_errors(
    tmp_path,
    monkeypatch,
    language,
):
    import boto3

    def no_aws(*args, **kwargs):
        pytest.fail("automatic phase review attempted to create an AWS session")

    monkeypatch.setattr(boto3, "Session", no_aws)
    directory, server = audit(tmp_path, language=language, imported=True)
    procedure = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    assert ("Revisión automática" if language == "es" else "Automatic phase review") in procedure
    assert "AWS" in procedure
    assert "1.1" in procedure
    error = propose(server, "unknown-item")
    assert ("No se pudo continuar" if language == "es" else "could not proceed") in error
    assert not any(row.type == "item_proposed" for row in read_logbook(directory).entries)


def test_not_applicable_requires_reason_and_auditor_declaration_is_forbidden(tmp_path):
    directory, server = audit(tmp_path)
    before = read_logbook(directory).entries
    propose(server, "1.1", basis="not_applicable", reason="")
    assert read_logbook(directory).entries == before
    assert propose_invalid(server, "auditor_declaration").is_error
    assert read_logbook(directory).entries == before
    propose(server, "1.1", basis="not_applicable", reason="Outside synthetic scope")
    proposal = read_logbook(directory).entries[-1]
    assert proposal.basis == "not_applicable"
    assert proposal.reason == "Outside synthetic scope"


def test_rejection_without_reason_stays_pending_and_does_not_repeat(tmp_path):
    directory, server = audit(tmp_path)
    propose(server, "1.1")
    proposal = read_logbook(directory).entries[-1]

    async def confirm(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    assert "1.1" in call_text(
        server, "review_item_reject", {"proposal_id": proposal.id}, callback=confirm
    )
    rejection = read_logbook(directory).entries[-1]
    assert rejection.type == "item_proposal_rejected" and rejection.reason is None
    assert "1.1" in summarize_phase("phase-1", read_logbook(directory), directory).required_open
    resumed = call_text(
        build_server(directory.name, base=tmp_path),
        "automatic_phase_review",
        {"phase_id": "phase-1"},
    )
    assert "1.1" not in resumed.split("Pending items:", 1)[1].splitlines()[0]


def test_pending_proposal_prevents_direct_closure_and_acceptance_satisfies_it(tmp_path):
    directory, server = audit(tmp_path)
    for item in get_phase("phase-1").items[1:]:
        record_resolution(directory, "phase-1", item.id, basis="limitation", reason="Not available")
    propose(server, "1.1")
    assert "confirmation" in call_text(server, "phase_close", {"phase_id": "phase-1"})
    proposal = read_logbook(directory).entries[-1]

    async def confirm(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    call_text(server, "review_item_accept", {"proposal_id": proposal.id}, callback=confirm)
    assert not summarize_phase("phase-1", read_logbook(directory), directory).required_open
    assert "closed" in call_text(server, "phase_close", {"phase_id": "phase-1"})
    assert read_logbook(directory).entries[-1].undecided_proposals == ()


def test_stale_question_cannot_overwrite_auditor_treatment(tmp_path):
    directory, server = audit(tmp_path)
    propose(server, "1.1")
    proposal = read_logbook(directory).entries[-1]

    async def auditor_addresses_item(ctx, params):
        record_resolution(directory, "phase-1", "1.1", basis="limitation", reason="Auditor answer")
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    result = call_text(
        server, "review_item_accept", {"proposal_id": proposal.id}, callback=auditor_addresses_item
    )
    assert "changed" in result or "no longer pending" in result
    assert len([row for row in read_logbook(directory).entries if row.type == "item_reviewed"]) == 1
    assert read_logbook(directory).entries[-1].reason == "Auditor answer"


def test_ui_review_availability_progress_and_pending_proposals(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    phases = build_ui_state(directory)["phases"]
    assert phases[0]["review_available"] is True
    assert phases[1]["review_available"] is False
    assert phases[0]["review_progress"] == {"reviewed": 0, "total": len(get_phase("phase-1").items)}
    assert phases[0]["pending_proposals"] == 0
    save_full_snapshot(directory, project, ())
    assert build_ui_state(directory)["phases"][1]["review_available"] is True
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_text(
        server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=_decline_reference
    )
    propose(server, "1.1")
    phase = build_ui_state(directory)["phases"][0]
    assert phase["review_progress"]["reviewed"] == 1
    assert phase["pending_proposals"] == 1
    close_phase(directory, "phase-1", undecided_proposals=(read_logbook(directory).entries[-1].id,))
    assert build_ui_state(directory)["phases"][0]["review_available"] is False
