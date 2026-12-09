import io
import json

import pytest

from drystone.logbook.store import append, read_logbook
from drystone.mcp.scribe import hook
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_logbook_full_entry import _full_entry
from tests.mcp.test_logbook_tool import _body
from tests.mcp.test_scribe_extract import _backend
from tests.project.test_project_store import make_project

_SONNET_55 = "claude-sonnet-5-5"
_SONNET_5 = "claude-sonnet-5"
_REFUSAL_TEXT = "Private explanation of the model switch"
_REQUEST_ID = "req_private_fixture"
_POINT = {"phase_id": "phase-1", "item_id": "1.1"}
_EVIDENCE = [{"path": "inputs/audit.txt"}]


def _user(turn, text):
    return {"type": "user", "uuid": turn, "message": {"role": "user", "content": text}}


def _assistant(model, **fields):
    return {
        "type": "assistant",
        "message": {"role": "assistant", "model": model, "content": "Review complete."},
        "requestId": _REQUEST_ID,
        **fields,
    }


def _fallback():
    return {
        "type": "system",
        "subtype": "model_refusal_fallback",
        "originalModel": _SONNET_55,
        "fallbackModel": _SONNET_5,
        "reason": _REFUSAL_TEXT,
        "requestId": _REQUEST_ID,
    }


def _project(root, language="en"):
    project = create_project(make_project(language=language, active_phase="phase-1"), base=root)
    start_phase(project, "phase-1")
    return project


def _stop(project, monkeypatch, rows, *annotations):
    transcript = project / "fixture.jsonl"
    if rows is not None:
        transcript.write_bytes(
            b"".join(
                (row if isinstance(row, bytes) else json.dumps(row).encode()) + b"\n"
                for row in rows
            )
        )
    payload = {
        "hook_event_name": "Stop",
        "session_id": "fixture-session",
        "transcript_path": str(transcript),
    }
    backend = _backend(*annotations)
    monkeypatch.setenv("DRYSTONE_PROJECT", project.name)
    monkeypatch.setenv("DRYSTONE_PROJECTS_DIR", str(project.parent))
    launches = []
    monkeypatch.setattr(hook, "_detach", launches.append)
    monkeypatch.setattr(hook, "_ConfiguredExtractor", lambda: backend)
    assert hook.run_hook("stop", io.StringIO(json.dumps(payload))) == 0
    assert launches == ([project] if rows is not None else [])
    assert hook.run_hook("extract", io.StringIO()) == 0
    assert len(backend.calls) == (1 if rows is not None else 0)


@pytest.mark.parametrize(("language", "label"), [("en", "Models"), ("es", "Modelos")])
@pytest.mark.parametrize("switch", [False, True])
def test_stop_records_and_logbook_shows_only_the_models_that_answered(
    tmp_path, monkeypatch, language, label, switch
):
    project = _project(tmp_path, language)
    first_answer = _assistant(_SONNET_55)
    first_answer["message"]["content"] = [{"type": "tool_use", "name": "fixture_tool", "id": "a"}]
    rows = [
        _user("old-turn", "Previous review"),
        _assistant("claude-opus-4-7"),
        _user("latest-turn", "Review the scope"),
        first_answer,
        {"type": "user", "message": {"role": "user", "content": [{"type": "tool_result"}]}},
        _assistant("sidechain-model", isSidechain=True),
        _assistant("meta-model", isMeta=True),
        _assistant("<synthetic>"),
        _assistant(["invalid-model"]),
        _assistant(""),
        b'{"message": invalid}',
        b"\xff",
        _fallback(),
        _assistant(_SONNET_5 if switch else _SONNET_55),
        _assistant(_SONNET_55),
    ]
    _stop(project, monkeypatch, rows, {"kind": "note", "text": "Scope reviewed."})

    expected = (_SONNET_55, _SONNET_5) if switch else (_SONNET_55,)
    view = read_logbook(project)
    (note,) = view.by_type("note")
    assert note.entry.answering_models == expected
    assert note.entry.schema_version == 1
    line = f"#{note.entry.seq} note pending_verification - latest-turn Scope reviewed."
    models = f"  {label}: {', '.join(expected)}"
    assert _full_entry(project, note.entry.seq) == (1, f"{line}\n{models}")
    assert _body(project, limit=1) == (
        f"Page 1 of 2\n{line}\n{models}\nProposed findings:\nNone on this page."
    )
    assert not view.problems
    for path in [project / "logbook.jsonl", *(project / "mcp").glob("*.json*")]:
        stored = path.read_text()
        assert _REFUSAL_TEXT not in stored
        assert _REQUEST_ID not in stored


def test_stop_passes_models_to_reviews_and_proposals(tmp_path, monkeypatch):
    project = _project(tmp_path)
    (project / "inputs").mkdir()
    (project / "inputs" / "audit.txt").write_text("Fixture evidence", encoding="utf-8")
    _stop(
        project,
        monkeypatch,
        [_user("review-turn", "Review 1.1 and propose a finding."), _assistant(_SONNET_55)],
        {"kind": "item_addressed", **_POINT, "conclusion": "Checked.", "citations": _EVIDENCE},
        {
            "kind": "proposed_finding",
            **_POINT,
            "title": "Review gap",
            "description": "Not all regions were reviewed.",
            "severity": "low",
            "citations": _EVIDENCE,
        },
    )
    view = read_logbook(project)
    review, proposal = view.entries[-2:]
    assert (review.type, proposal.type) == ("item_reviewed", "proposed_finding")
    assert review.answering_models == proposal.answering_models == (_SONNET_55,)
    models = f"  Models: {_SONNET_55}"
    review_line = f"#{review.seq} item_reviewed evidence 1.1 - Checked."
    assert _body(project, limit=1) == (
        f"Page 1 of 2\n{review_line}\n{models}\nProposed findings:\nH-1 Review gap (low)\n{models}"
    )
    assert _full_entry(project, proposal.seq) == (
        1,
        f"#{proposal.seq} proposed_finding - 1.1 review-turn "
        f"H-1 Review gap (low): Not all regions were reviewed.\n{models}\n"
        "  Sources: inputs/audit.txt",
    )


def test_stop_does_not_add_a_review_with_models_to_a_closed_phase(tmp_path, monkeypatch):
    project = _project(tmp_path)
    append(project, {"type": "phase_closed", "phase_id": "phase-1"})
    _stop(
        project,
        monkeypatch,
        [_user("closed-turn", "Review 1.1."), _assistant(_SONNET_55)],
        {"kind": "item_addressed", **_POINT, "basis": "limitation", "reason": "Cannot verify."},
    )
    assert not read_logbook(project).by_type("item_reviewed")
    state = json.loads((project / "mcp" / "scribe_state.jsonl").read_text().splitlines()[-1])
    assert state["rejections"] == [
        "Could not mark 1.1 as addressed: phase phase-1 is not in progress"
    ]


def test_amendment_models_do_not_get_attributed_to_the_amended_entry(tmp_path, monkeypatch):
    project = _project(tmp_path)
    original = append(
        project,
        {"type": "note", "origin": "auditor", "confirmed_by_auditor": True, "text": "Old note."},
    )
    _stop(
        project,
        monkeypatch,
        [_user("amend-turn", "Correct my note."), _assistant(_SONNET_55)],
        {
            "kind": "amendment",
            "target_id": original.id,
            "reason": "Correction.",
            "changes": {"text": "Corrected note."},
        },
    )
    view = read_logbook(project)
    amendment = view.entries[-1]
    assert amendment.answering_models == (_SONNET_55,)
    assert view.by_id(original.id).entry.answering_models == ()
    assert _full_entry(project, original.seq) == (1, f"#{original.seq} note - - - Corrected note.")
    assert _full_entry(project, amendment.seq) == (
        1,
        f"#{amendment.seq} amendment - - amend-turn target #{original.seq}: Correction.\n"
        f"  Models: {_SONNET_55}\n  Original (turn -): Old note.\n  Change: text: Corrected note.",
    )


def test_legacy_direct_and_model_less_entries_render_as_before(tmp_path, monkeypatch):
    project = _project(tmp_path)
    book = project / "logbook.jsonl"
    legacy = {
        "schema_version": 1,
        "seq": read_logbook(project).entries[-1].seq + 1,
        "id": "f" * 32,
        "ts": "2026-01-01T00:00:00Z",
        "type": "note",
        "origin": "agent_proposed",
        "confirmed_by_auditor": True,
        "turn_id": "old-turn",
        "text": "Old note.",
    }
    with book.open("ab") as stream:
        stream.write(json.dumps(legacy).encode() + b"\n")
    direct = append(
        project,
        {"type": "note", "origin": "auditor", "confirmed_by_auditor": True, "text": "Direct note."},
    )
    before = book.read_bytes()
    _stop(project, monkeypatch, None)
    assert book.read_bytes() == before
    _stop(
        project,
        monkeypatch,
        [_user("no-model-turn", "Add a note."), _assistant("<synthetic>"), b"not JSON"],
        {"kind": "note", "text": "No model known."},
    )
    view = read_logbook(project)
    assert not view.problems
    old, direct_read, annotated = [row.entry for row in view.by_type("note")]
    assert direct_read == direct
    assert old.answering_models == direct.answering_models == annotated.answering_models == ()
    assert book.read_bytes().startswith(before)
    assert b'"answering_models"' not in book.read_bytes()
    lines = [
        f"#{old.seq} note - - old-turn Old note.",
        f"#{direct.seq} note - - - Direct note.",
        f"#{annotated.seq} note pending_verification - no-model-turn No model known.",
    ]
    assert _body(project, limit=3) == "\n".join(
        ["Page 1 of 2", *lines, "Proposed findings:", "None on this page."]
    )
    for entry, line in zip((old, direct_read, annotated), lines, strict=True):
        assert _full_entry(project, entry.seq) == (1, line)
