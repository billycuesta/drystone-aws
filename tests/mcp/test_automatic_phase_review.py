"""Automatic phase review at the MCP conversation boundary."""

import pytest
from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.mcp.ui_state import build_ui_state
from drystone.phases.progress import record_resolution, start_phase, summarize_phase
from drystone.project.store import create_project
from tests.mcp.test_confirm import call_text
from tests.project.test_project_store import make_project


@pytest.mark.parametrize("language", ["en", "es"])
def test_review_resumes_and_preserves_auditor_work(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    record_resolution(directory, "phase-1", "1.1", basis="limitation", reason="Not available")
    server = build_server(project.slug, base=tmp_path)
    procedure = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    assert "1.1" not in procedure.split("Pending items:")[-1]
    assert "1.2" in procedure
    assert "AWS" in procedure
    assert "evidence" in procedure.lower() or "evidencia" in procedure.lower()
    result = call_text(
        server,
        "review_item_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.2",
            "basis": "limitation",
            "reason": "Cannot determine from captured evidence",
        },
    )
    assert "1.2" in result
    view = read_logbook(directory)
    assert view.entries[-1].type == "item_proposed"
    assert view.entries[-1].origin == "agent_proposed"
    assert "1.2" in summarize_phase("phase-1", view, directory).required_open
    assert (
        "1.2"
        not in call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}).split(
            "Pending items:"
        )[-1]
    )
    phase = build_ui_state(directory)["phases"][0]
    assert phase["pending_proposals"] == 1
    assert phase["review_progress"] == {"reviewed": 2, "total": len(phase["items"])}


def test_proposal_decisions_require_auditor_confirmation(tmp_path):
    project = make_project(language="en")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)

    async def without_reference(ctx, params):
        return ElicitResult(action="accept", content={"decision": "without"})

    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=without_reference)
    for item in ("1.1", "1.2"):
        call_text(
            server,
            "review_item_propose",
            {
                "phase_id": "phase-1",
                "item_id": item,
                "basis": "limitation",
                "reason": "Open question",
            },
        )
    first = read_logbook(directory).entries[-2].id
    second = read_logbook(directory).entries[-1].id
    assert "confirmation" in call_text(server, "review_item_accept", {"proposal_id": first})
    # Phase start, items-only run start (proposals need one) and two proposals.
    assert len(read_logbook(directory).entries) == 4

    async def confirm(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    assert "1.1" in call_text(
        server, "review_item_accept", {"proposal_id": first}, callback=confirm
    )
    assert "1.1" not in summarize_phase("phase-1", read_logbook(directory), directory).required_open
    assert "1.2" in call_text(
        server,
        "review_item_reject",
        {
            "proposal_id": second,
            "reason": "Need a different source",
        },
        callback=confirm,
    )
    view = read_logbook(directory)
    assert view.entries[-1].type == "item_proposal_rejected"
    assert view.entries[-1].reason == "Need a different source"
    assert "1.2" in summarize_phase("phase-1", view, directory).required_open
    assert (
        "1.2"
        not in call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}).split(
            "Pending items:"
        )[-1]
    )


def test_review_respects_full_snapshot_prerequisite(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)
    assert build_ui_state(directory)["phases"][1]["review_available"] is False
    result = call_text(server, "automatic_phase_review", {"phase_id": "phase-2"})
    assert "snapshot" in result.lower()
    assert not any(e.type == "item_proposed" for e in read_logbook(directory).entries)
