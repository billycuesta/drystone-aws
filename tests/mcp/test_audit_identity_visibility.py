import json
from datetime import timedelta

import pytest

from drystone.logbook.store import append, read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_reading import NOW, call_server_tool, save_full_snapshot
from tests.mcp.test_scribe_extract import _archive, _backend, extract_pending
from tests.project.test_project_store import make_project

_KEY = "iam/account_summary"
_READERS = (("phase_facts", {"item_id": "1.1"}), ("project_status", {}))


@pytest.fixture
def phase_one(tmp_path):
    project = make_project(active_phase="phase-1", language="en")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    return project, directory


def test_audit_identity_answer_and_declined_live_read(tmp_path, phase_one):
    project, directory = phase_one
    arn = f"arn:aws:iam::{project.account_id}:user/auditor"
    snapshot = save_full_snapshot(directory, project, [entry(_KEY, "global", {})], collected_by=arn)
    server = build_server(project.slug, base=tmp_path)
    (row,) = read_logbook(directory).by_type("item_reviewed")
    review = row.entry
    assert review.item_id == "1.1" and arn in review.conclusion
    before = read_logbook(directory).entries

    token = f"[[evidence:{snapshot}/snapshot/manifest@global]]"
    for tool, kwargs in _READERS:
        output = call_server_tool(server, tool, **kwargs)
        assert arn in output and "STS" in output and "before snapshot collection" in output
        assert "1.1" in output and output.splitlines()[-1] == token
    assert read_logbook(directory).entries == before
    _archive(
        directory,
        text="Which identity are we auditing with?",
        result=call_server_tool(server, "project_status"),
        result_tool="mcp__drystone__project_status",
        assistant=f"We are auditing with {arn}.",
        turn="identity-question",
    )
    archived = (directory / "mcp" / "turns.jsonl").read_text(encoding="utf-8")
    assert json.loads(archived)["citations"] == [token]
    extract_pending(directory, _backend())

    # Replay the stale assistant claim after the auditor rejects the proposed live call.
    candidate = "No audit identity was recorded in the snapshot."
    _archive(directory, text="No, do not run a live read.", assistant=candidate, turn="declined")
    extract_pending(
        directory,
        _backend({"kind": "note", "phase_id": "phase-1", "item_id": "1.1", "text": candidate}),
    )
    view = read_logbook(directory)
    assert [entry.type for entry in view.entries[len(before) :]] == ["discrepancy"]
    proposal = view.entries[-1]
    assert (proposal.target_id, proposal.turn_id) == (review.id, "declined")
    assert candidate in proposal.auditor_statement
    assert "Candidate note" in proposal.auditor_statement
    assert proposal.evidence_statement == review.conclusion
    assert proposal.citations == review.citations
    assert view.by_id(review.id).entry == review


@pytest.mark.parametrize("manifest_only", [False, True])
def test_identity_readers_report_no_recorded_caller(tmp_path, phase_one, manifest_only):
    project, directory = phase_one
    server = build_server(project.slug, base=tmp_path)
    arn = f"arn:aws:iam::{project.account_id}:user/unrecorded"
    if manifest_only:
        save_full_snapshot(directory, project, [entry(_KEY, "global", {})], collected_by=arn)
    for tool, kwargs in _READERS:
        output = call_server_tool(server, tool, **kwargs)
        assert "No audit identity recorded" in output
        assert arn not in output
    assert not read_logbook(directory).by_type("item_reviewed")


def test_identity_citation_uses_recorded_source_after_new_snapshot(tmp_path, phase_one):
    project, directory = phase_one
    arn = f"arn:aws:iam::{project.account_id}:role/recorded"
    newer_arn = f"arn:aws:iam::{project.account_id}:role/replacement"
    entries = [entry(_KEY, "global", {})]
    original = save_full_snapshot(directory, project, entries, collected_by=arn)
    server = build_server(project.slug, base=tmp_path)
    newer_time = NOW + timedelta(days=1)
    replacement = save_full_snapshot(
        directory,
        project,
        [entry.model_copy(update={"collected_at": newer_time}) for entry in entries],
        started_at=newer_time,
        collected_by=newer_arn,
    )
    token = f"[[evidence:{original}/snapshot/manifest@global]]"
    for tool, kwargs in _READERS:
        output = call_server_tool(server, tool, **kwargs)
        assert arn in output and newer_arn not in output
        assert output.splitlines()[-1] == token
        assert f"[[evidence:{replacement}/snapshot/manifest@global]]" not in output


def test_identity_can_use_a_saved_sts_read_without_a_snapshot(tmp_path, phase_one):
    project, directory = phase_one
    arn = f"arn:aws:sts::{project.account_id}:assumed-role/audit/session"
    path = "live/identity/run.json"
    artefact = directory / path
    artefact.parent.mkdir(parents=True)
    result = {"command": "aws sts get-caller-identity", "outcome": "success", "exit_code": 0}
    artefact.write_text(
        json.dumps(
            {
                **result,
                "account_id": project.account_id,
                "stdout": json.dumps({"Arn": arn, "Account": project.account_id}),
                "truncated": False,
            }
        ),
        encoding="utf-8",
    )
    append(directory, {"type": "live_read", "citations": [{"path": path}], **result})
    server = build_server(project.slug, base=tmp_path)
    for tool, kwargs in _READERS:
        output = call_server_tool(server, tool, **kwargs)
        assert arn in output and "recorded STS identity read" in output
        assert output.splitlines()[-1] == f"[[file:{path}]]"
    _archive(
        directory,
        result=call_server_tool(server, "phase_facts", item_id="1.1"),
        result_tool="mcp__drystone__phase_facts",
    )
    archived = (directory / "mcp" / "turns.jsonl").read_text(encoding="utf-8")
    assert json.loads(archived)["citations"] == [f"[[file:{path}]]"]
    assert len(read_logbook(directory).by_type("live_read")) == 1
