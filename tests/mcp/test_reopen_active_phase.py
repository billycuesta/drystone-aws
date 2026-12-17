"""Replay reopening and resuming through MCP and the scribe, without live services."""

import json
from functools import partial

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp import closure
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.project.store import create_project, load_project, save_project
from tests.facts.test_tables import entry
from tests.mcp.test_confirm import call_text
from tests.mcp.test_reading import call_server_tool, save_full_snapshot, unalias, untrusted_payload
from tests.mcp.test_scribe_extract import _archive, _backend, _state
from tests.mcp.test_scribe_phase_evidence import _review, _source, _token
from tests.project.test_project_store import make_project

_COVERAGE = "iam/roles"
_PRE_REOPEN = "guardduty/detectors"
_TRUST = "iam/authorization_details"
_ORGANIZATION = "organizations/organization"


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


@pytest.fixture
def audit(tmp_path):
    project = make_project(language="en")
    directory = create_project(project, base=tmp_path)
    snapshot = save_full_snapshot(
        directory,
        project,
        [
            entry(_COVERAGE, "global", None, CollectionStatus.access_denied),
            entry(_PRE_REOPEN, "global", None, CollectionStatus.service_disabled),
            entry(_TRUST, "global", {"RoleDetailList": []}),
            entry(_ORGANIZATION, "global", {}),
        ],
    )
    server = build_server(project.slug, base=tmp_path)
    return directory, snapshot, server


def _show_evidence(directory, call, source, turn):
    output = call("read_evidence", key=source["key"], region=source["region"])
    assert _token(source) in output.splitlines()
    _archive(directory, turn=turn, result=output)
    extract_pending(directory, _backend())


def _conclude(directory, turn, item, conclusion, *sources):
    _archive(directory, turn=turn, text=conclusion)
    phase = f"phase-{item.partition('.')[0]}"
    extract_pending(
        directory, _backend(_review(*sources, phase=phase, item=item, conclusion=conclusion))
    )
    return _state(directory)[-1]["rejections"]


def _assert_review(directory, item, conclusion, *sources):
    (review,) = (
        row.entry
        for row in read_logbook(directory).by_type("item_reviewed")
        if row.entry.item_id == item
    )
    assert (review.basis, review.conclusion) == ("evidence", conclusion)
    assert [citation.model_dump() for citation in review.citations] == list(sources)


def _set_active_item(directory, item):
    slug, root = directory.name, directory.parent
    project = load_project(slug, base=root)
    save_project(slug, project.model_copy(update={"active_item": item}), base=root)


def _assert_active(directory, call, phase_id):
    saved = load_project(directory.name, base=directory.parent)
    assert (saved.active_phase, saved.active_item) == (phase_id, None)
    panel = json.loads((directory / "mcp/ui_state.json").read_text())["phase"]
    assert (panel["id"], panel["status"]) == (phase_id, "in_progress")
    status = call("phase_status")
    assert f"{phase_id}: {get_phase(phase_id).title}" in status
    assert "Status: in_progress" in status
    project_status = call("project_status")
    assert f"Active phase: {phase_id}" in project_status.splitlines()
    assert "Active phase status: in_progress" in project_status.splitlines()


async def _confirm_close(ctx, params):
    return ElicitResult(action="accept", content={"decision": "Cerrar"})


def test_reopen_switches_active_phase_and_resume_preserves_its_opening(audit):
    directory, snapshot, server = audit
    call = partial(read_call, server)
    assert "Phase started." in call("phase_start", phase_id="phase-1")
    assert "phase-1 closed" in call_text(server, "phase_close", callback=_confirm_close)

    assert "Phase started." in call("phase_start", phase_id="phase-5")
    phase_five_source = _source(snapshot, _ORGANIZATION)
    _show_evidence(directory, call, phase_five_source, "before-switching")
    _set_active_item(directory, "5.5")

    reopened = call("phase_reopen", phase_id="phase-1")
    coverage_source = _source(snapshot, _COVERAGE)
    coverage = call("phase_facts", item_id="1.7")
    assert _token(coverage_source) in coverage.splitlines()
    _archive(
        directory, turn="read-coverage", result=coverage, result_tool="mcp__drystone__phase_facts"
    )
    extract_pending(directory, _backend())

    conclusion = "IAM roles could not be collected because access was denied."
    assert _conclude(directory, "record-coverage", "1.7", conclusion, coverage_source) == []
    _assert_review(directory, "1.7", conclusion, coverage_source)
    assert reopened == "phase-1 reopened. Active phase: phase-1"
    _assert_active(directory, call, "phase-1")
    assert "phase-1 closed" in call_text(server, "phase_close", callback=_confirm_close)
    (latest_close,) = read_logbook(directory).by_type("phase_closed")[-1:]
    assert "1.7" not in latest_close.entry.declared_limitations

    _set_active_item(directory, "1.2")
    before = read_logbook(directory).entries
    resumed = call("phase_start", phase_id=5)
    _assert_active(directory, call, "phase-5")
    assert read_logbook(directory).entries == before
    recap, script = untrusted_payload(resumed).split("\n", 1)
    assert recap == "Phase resumed. Active phase: phase-5. Required progress: 0/10."
    assert script == untrusted_payload(call("phase_status"))

    after_resume = _source(snapshot, _TRUST)
    _show_evidence(directory, call, after_resume, "read-role-trust")
    conclusion = "No role trust statements appear in the saved authorization details."
    assert _conclude(directory, "record-role-trust", "5.5", conclusion, after_resume) == []
    _assert_review(directory, "5.5", conclusion, after_resume)
    conclusion = "Reviewed the saved trust policies and organization evidence for external trust."
    sources = (phase_five_source, after_resume)
    assert _conclude(directory, "record-external-trust", "5.6", conclusion, *sources) == []
    _assert_review(directory, "5.6", conclusion, *sources)


def test_reopen_does_not_reuse_evidence_from_previous_opening(audit):
    directory, snapshot, server = audit
    call = partial(read_call, server)
    call("phase_start", phase_id=1)
    stale = _source(snapshot, _PRE_REOPEN)
    _show_evidence(directory, call, stale, "before-reopen")
    assert "phase-1 closed" in call_text(server, "phase_close", callback=_confirm_close)
    call("phase_start", phase_id=5)
    call("phase_reopen", phase_id="phase-1")

    conclusion = "GuardDuty was disabled in the snapshot."
    assert _conclude(directory, "try-stale-coverage", "1.7", conclusion, stale) == [
        "Could not mark 1.7 as addressed: snapshot citation was not emitted in the current phase"
    ]
    assert not read_logbook(directory).by_type("item_reviewed")


def test_refused_reopen_and_closed_start_do_not_change_project_or_logbook(audit):
    directory, _, server = audit
    call = partial(read_call, server)
    call("phase_start", phase_id=1)
    assert "phase-1 closed" in call_text(server, "phase_close", callback=_confirm_close)
    call("phase_start", phase_id=5)
    _set_active_item(directory, "5.5")
    paths = [directory / name for name in ("project.json", "logbook.jsonl")]
    before = [path.read_bytes() for path in paths]

    assert call("phase_reopen", phase_id="phase-5") == "phase phase-5 is not closed"
    assert [path.read_bytes() for path in paths] == before
    refused = call("phase_start", phase_id=1)
    assert (
        untrusted_payload(refused)
        == "phase phase-1 is already started or closed. Use phase_reopen to reopen it."
    )
    assert [path.read_bytes() for path in paths] == before


@pytest.mark.parametrize("failed_write", ["save_project", "reopen_phase"])
def test_reopen_write_failure_leaves_project_and_logbook_unchanged(
    audit, monkeypatch, failed_write
):
    directory, _, server = audit
    call = partial(read_call, server)
    call("phase_start", phase_id=1)
    assert "phase-1 closed" in call_text(server, "phase_close", callback=_confirm_close)
    call("phase_start", phase_id=5)
    _set_active_item(directory, "5.5")
    paths = [directory / name for name in ("project.json", "logbook.jsonl")]
    before = [path.read_bytes() for path in paths]

    def fail(*args, **kwargs):
        raise OSError("simulated write failure")

    monkeypatch.setattr(closure, failed_write, fail)
    assert call("phase_reopen", phase_id="phase-1") == (
        "Could not reopen the phase; check the phase and its status"
    )
    assert [path.read_bytes() for path in paths] == before
