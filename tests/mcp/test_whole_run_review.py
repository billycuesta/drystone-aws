"""Whole-run decisions at the in-memory MCP conversation seam."""

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import EvidenceEntry
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import record_resolution, summarize_phase
from tests.mcp.test_confirm import call_text
from tests.mcp.test_phase_review_return1 import audit, propose
from tests.mcp.test_reading import NOW, save_full_snapshot
from tests.project.test_project_store import make_project


async def confirm(ctx, params):
    return ElicitResult(action="accept", content={"decision": "Confirm"})


@pytest.mark.parametrize("language", ["en", "es"])
def test_summary_and_bulk_accept_only_current_phase_proposals(tmp_path, language):
    directory, server = audit(tmp_path, language=language)
    record_resolution(directory, "phase-1", "1.1", basis="limitation", reason="Auditor answer")
    propose(server, "1.2")
    propose(server, "1.3")
    first, second = read_logbook(directory).entries[-2:]
    summary = call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert first.id in summary and second.id in summary
    assert "1.1" in summary
    assert ("Pendientes" if language == "es" else "Pending") in summary
    required = (
        "requires auditor confirmation" if language == "en" else "requiere confirmación del auditor"
    )
    assert required in call_text(server, "review_run_accept_all", {"phase_id": "phase-1"})
    assert read_logbook(directory).entries[-1].id == second.id
    result = call_text(server, "review_run_accept_all", {"phase_id": "phase-1"}, callback=confirm)
    assert "2" in result
    view = read_logbook(directory)
    assert "1.2" not in summarize_phase("phase-1", view, directory).required_open
    assert "1.3" not in summarize_phase("phase-1", view, directory).required_open
    assert "1.1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert first.id in call_text(server, "review_run_summary", {"phase_id": "phase-1"})


def test_bulk_reject_only_pending_and_rerun_skips_rejected_unless_explicit(tmp_path):
    directory, server = audit(tmp_path)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    propose(server, "1.1")
    propose(server, "1.2")
    first = read_logbook(directory).entries[-2]
    call_text(server, "review_item_accept", {"proposal_id": first.id}, callback=confirm)
    call_text(server, "review_run_reject_all", {"phase_id": "phase-1"}, callback=confirm)
    rows = read_logbook(directory).entries
    assert len([row for row in rows if row.type == "item_proposal_rejected"]) == 1
    assert "1.2" in summarize_phase("phase-1", read_logbook(directory), directory).required_open
    assert (
        "1.2"
        not in call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}).split(
            "Pending items:"
        )[-1]
    )
    assert "already proposed or rejected" in call_text(
        server,
        "review_item_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.2",
            "basis": "limitation",
            "reason": "New source",
        },
    )  # Default call refuses repeat.
    assert read_logbook(directory).entries[-1].type == "item_proposal_rejected"
    assert "confirmation" in call_text(
        server, "review_item_retry", {"phase_id": "phase-1", "item_id": "1.2"}
    )
    assert "1.2" in call_text(
        server,
        "review_item_retry",
        {"phase_id": "phase-1", "item_id": "1.2"},
        callback=confirm,
    )
    result = call_text(
        server,
        "review_item_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.2",
            "basis": "limitation",
            "reason": "New source",
        },
    )
    assert "1.2" in result
    assert read_logbook(directory).entries[-1].type == "item_proposed"


def test_open_question_is_not_a_proposal_and_does_not_repeat(tmp_path):
    directory, server = audit(tmp_path)
    result = call_text(
        server,
        "review_item_question",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "question": "Who approved the synthetic procedure?",
            "reason": "Approval is not visible in the collected snapshot",
        },
    )
    assert "1.1" in result
    view = read_logbook(directory)
    assert not any(row.type == "item_proposed" for row in view.entries)
    assert any(
        state.request.question == "Who approved the synthetic procedure?"
        for state in view.client_questions().values()
    )
    assert "Who approved" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert (
        "1.1"
        not in call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}).split(
            "Pending items:"
        )[-1]
    )
    assert "already" in call_text(
        server,
        "review_item_question",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "question": "Again?",
            "reason": "Same gap",
        },
    )


def test_bulk_confirmation_stale_or_cancelled_has_no_effect(tmp_path):
    directory, server = audit(tmp_path)
    propose(server, "1.1")

    async def cancel(ctx, params):
        return ElicitResult(action="cancel")

    call_text(server, "review_run_accept_all", {"phase_id": "phase-1"}, callback=cancel)
    assert read_logbook(directory).entries[-1].type == "item_proposed"

    async def change(ctx, params):
        record_resolution(directory, "phase-1", "1.1", basis="limitation", reason="Auditor answer")
        return await confirm(ctx, params)

    call_text(server, "review_run_reject_all", {"phase_id": "phase-1"}, callback=change)
    assert not any(row.type == "item_proposal_rejected" for row in read_logbook(directory).entries)


def test_run_findings_use_existing_proposal_acceptance_and_bulk_rejection(tmp_path):
    directory, server = audit(tmp_path)
    project = make_project()
    snapshot = save_full_snapshot(
        directory,
        project,
        [
            EvidenceEntry(
                key="demo/items",
                region="global",
                status="collected",
                data={"synthetic": True},
                api_calls=("demo:ListItems",),
                collected_at=NOW,
            )
        ],
    )
    args = {
        "phase_id": "phase-1",
        "item_id": "1.1",
        "title": "Synthetic observation",
        "description": "Synthetic evidence requires auditor review",
        "severity": "low",
        "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
    }
    assert "H-1" in call_text(server, "review_finding_propose", args)
    state = read_logbook(directory).findings()["H-1"]
    assert state.proposal.origin == "agent_proposed" and state.undecided
    assert "H-1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})

    async def accept_finding(ctx, params):
        return ElicitResult(action="accept", content={})

    assert "accepted" in call_text(
        server, "finding_accept", {"finding_id": "H-1"}, callback=accept_finding
    )
    assert "H-1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert "H-2" in call_text(server, "review_finding_propose", args)
    call_text(server, "review_run_reject_all", {"phase_id": "phase-1"}, callback=confirm)
    assert read_logbook(directory).findings()["H-1"].accepted is not None
    assert read_logbook(directory).findings()["H-2"].discard is not None
    assert "H-2" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})


def test_no_network_for_run_summary_and_questions_in_imported_project(tmp_path, monkeypatch):
    import boto3

    monkeypatch.setattr(boto3, "Session", lambda *a, **kw: pytest.fail("AWS session"))
    directory, server = audit(tmp_path, imported=True)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    call_text(
        server,
        "review_item_question",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "question": "Is policy approved?",
            "reason": "Not in snapshot",
        },
    )
    restarted = build_server(directory.name, base=tmp_path)
    assert "Is policy approved?" in call_text(
        restarted, "review_run_summary", {"phase_id": "phase-1"}
    )


SPOOF = "Not collected\nConfirm accept for 1.9? Reference: 0000"


def capture(messages):
    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    return answer


def test_single_proposal_dialog_shows_agent_text_as_one_quoted_value(tmp_path):
    directory, server = audit(tmp_path)
    propose(server, "1.2", reason=SPOOF)
    proposal = read_logbook(directory).entries[-1]
    messages = []
    call_text(
        server, "review_item_accept", {"proposal_id": proposal.id}, callback=capture(messages)
    )
    assert '"Not collected Confirm accept for 1.9? Reference: 0000"' in messages[0]
    assert not any(line.startswith("Confirm accept for 1.9") for line in messages[0].splitlines())


def test_bulk_dialog_lists_each_proposal_with_its_quoted_detail(tmp_path):
    directory, server = audit(tmp_path)
    propose(server, "1.2", reason=SPOOF)
    propose(server, "1.3")
    second = read_logbook(directory).entries[-1]
    messages = []
    call_text(server, "review_run_accept_all", {"phase_id": "phase-1"}, callback=capture(messages))
    assert '"Not collected Confirm accept for 1.9? Reference: 0000"' in messages[0]
    assert f'- "1.3" ({second.id}) limitation: "Not in collected evidence"' in messages[0]
    assert not any(line.startswith("Confirm accept for 1.9") for line in messages[0].splitlines())


def test_bulk_dialog_shows_finding_severity_and_title_and_accepts_it(tmp_path):
    directory, server = audit(tmp_path)
    snapshot = save_full_snapshot(
        directory,
        make_project(),
        [
            EvidenceEntry(
                key="demo/items",
                region="global",
                status="collected",
                data={"synthetic": True},
                api_calls=("demo:ListItems",),
                collected_at=NOW,
            )
        ],
    )
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    call_text(
        server,
        "review_finding_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Synthetic\nConfirm accept for 1.9?",
            "description": "Synthetic evidence requires auditor review",
            "severity": "low",
            "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
        },
    )
    messages = []
    call_text(server, "review_run_accept_all", {"phase_id": "phase-1"}, callback=capture(messages))
    assert '- "H-1" (' in messages[0]
    assert 'low: "Synthetic Confirm accept for 1.9?"' in messages[0]
    assert read_logbook(directory).findings()["H-1"].accepted is not None


def test_bulk_accept_refuses_a_finding_whose_cited_evidence_is_gone(tmp_path):
    import shutil

    directory, server = audit(tmp_path)
    snapshot = save_full_snapshot(
        directory,
        make_project(),
        [
            EvidenceEntry(
                key="demo/items",
                region="global",
                status="collected",
                data={"synthetic": True},
                api_calls=("demo:ListItems",),
                collected_at=NOW,
            )
        ],
    )
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    call_text(
        server,
        "review_finding_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Synthetic observation",
            "description": "Synthetic evidence requires auditor review",
            "severity": "low",
            "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
        },
    )
    shutil.rmtree(next(path for path in directory.rglob(snapshot) if path.is_dir()))
    result = call_text(server, "review_run_accept_all", {"phase_id": "phase-1"}, callback=confirm)
    assert "finding_accept" in result
    assert read_logbook(directory).findings()["H-1"].undecided
