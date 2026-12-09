import io
import json
import subprocess
import sys

import pytest

from drystone.ai.backends import ClaudeCodeBackend
from drystone.ai.config import AIConfig, save_config
from drystone.cli import main as cli
from drystone.logbook.store import append, read_logbook
from drystone.mcp.scribe import extract
from drystone.project.store import create_project
from tests.project.test_project_store import make_project


@pytest.fixture
def project(tmp_path, monkeypatch):
    model = make_project()
    directory = create_project(model, base=tmp_path)
    monkeypatch.setenv("DRYSTONE_PROJECT", model.slug)
    monkeypatch.setenv("DRYSTONE_PROJECTS_DIR", str(tmp_path))
    return directory


def _stdin(project, monkeypatch, turn_id, message):
    transcript = project / "hook-fixture.jsonl"
    transcript.write_text(
        json.dumps(
            {"type": "user", "uuid": turn_id, "message": {"role": "user", "content": message}}
        )
        + "\n",
        encoding="utf-8",
    )
    payload = {
        "session_id": "stub-session",
        "transcript_path": str(transcript),
        "hook_event_name": "Stop",
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))


def test_stop_cli_is_silent_archives_and_detaches(project, monkeypatch, capsys):
    launches = []
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **kwargs: launches.append((argv, kwargs)))
    _stdin(project, monkeypatch, "turn-1", "Test the Stop hook")
    assert cli.main(["hook", "stop"]) == 0
    ((argv, options),) = launches
    assert argv == [sys.executable, "-P", "-m", "drystone", "hook", "extract"]
    assert options["start_new_session"] and options["cwd"] == project
    assert all(options[stream] == subprocess.DEVNULL for stream in ("stdin", "stdout", "stderr"))
    assert json.loads((project / "mcp" / "turns.jsonl").read_text())["turn_id"] == "turn-1"

    monkeypatch.setattr(sys, "stdin", io.StringIO("not JSON"))
    assert cli.main(["hook", "stop"]) == 0
    assert len(launches) == 1
    assert "invalid Stop payload" in (project / "mcp" / "scribe_errors.jsonl").read_text()
    assert capsys.readouterr() == ("", "")


def test_extract_cli_uses_configured_claude_and_exposes_latest_archive_notice(
    project, monkeypatch, capsys
):
    save_config(AIConfig(backend="claude-code", model="test-claude"))
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: None)
    replies = iter(
        [
            "bad JSON",
            "still bad JSON",
            json.dumps({"annotations": [{"kind": "note", "text": "Latest turn\nRecorded"}]}),
            json.dumps({"annotations": [{"kind": "note", "text": "Older retried turn"}]}),
        ]
    )
    calls = []

    def complete(self, prompt, *, system, timeout):
        calls.append((self.model, prompt))
        return next(replies)

    monkeypatch.setattr(ClaudeCodeBackend, "complete", complete)
    assert extract.last_annotated_summaries(project) == ()
    for turn_id, text in [("turn-1", "Older turn"), ("turn-2", "Latest turn")]:
        _stdin(project, monkeypatch, turn_id, text)
        assert cli.main(["hook", "stop"]) == 0
    assert cli.main(["hook", "extract"]) == 0
    assert extract.last_annotated_summaries(project) == ("note: Latest turn Recorded",)
    assert cli.main(["hook", "extract"]) == 0
    assert extract.last_annotated_summaries(project) == ("note: Latest turn Recorded",)
    assert [model for model, _ in calls] == ["test-claude"] * 4
    turns = [json.loads(prompt.splitlines()[-2]) for _, prompt in calls]
    assert [turn["auditor_text"] for turn in turns] == [
        "Older turn",
        "Older turn",
        "Latest turn",
        "Older turn",
    ]
    assert [turn["previous_turns"] for turn in turns] == [
        [],
        [],
        [{"auditor_text": "Older turn", "assistant_text": ""}],
        [],
    ]
    assert capsys.readouterr() == ("", "")


def test_stop_hook_separates_saved_annotations_from_rejections(project, monkeypatch):
    save_config(AIConfig(backend="claude-code", model="test-claude"))
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: None)
    (project / "inputs").mkdir()
    (project / "inputs" / "sample.txt").write_text("Synthetic evidence", encoding="utf-8")
    reply = {
        "annotations": [
            {"kind": "note", "text": "Reviewed the scope"},
            {"kind": "note", "text": "Missing URL", "basis": "external_reference"},
            {
                "kind": "proposed_finding",
                "phase_id": "phase-1",
                "item_id": "1.99",
                "title": "Invalid point",
                "description": "Not in the catalog",
                "severity": "medium",
                "citations": [{"path": "inputs/sample.txt"}],
            },
        ]
    }
    monkeypatch.setattr(ClaudeCodeBackend, "complete", lambda *args, **kwargs: json.dumps(reply))
    _stdin(project, monkeypatch, "mixed-turn", "Record the scope review")
    assert cli.main(["hook", "stop"]) == 0
    assert cli.main(["hook", "extract"]) == 0

    book = read_logbook(project)
    (note,) = book.by_type("note")
    assert note.entry.text == "Reviewed the scope"
    assert not book.by_type("proposed_finding")
    saved = ["note: Reviewed the scope"]
    rejected = [
        "Could not record note: external reference requires an HTTP or HTTPS URL",
        "Could not record proposed_finding: unknown catalog item",
    ]
    state = json.loads((project / "mcp" / extract.STATE).read_text().splitlines()[-1])
    assert state["summaries"] == saved
    assert state["rejections"] == rejected
    ui = json.loads((project / "mcp" / "ui_state.json").read_text())
    assert ui["last_annotations"] == {
        "turn_id": "mixed-turn",
        "lines": saved,
        "rejections": rejected,
    }


def _correction_turn(project, monkeypatch, annotation, message):
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: None)
    reply = json.dumps({"annotations": [{"kind": "amendment", **annotation}]})
    monkeypatch.setattr(ClaudeCodeBackend, "complete", lambda *args, **kwargs: reply)
    _stdin(project, monkeypatch, "correction-turn", message)
    assert cli.main(["hook", "stop"]) == 0
    assert cli.main(["hook", "extract"]) == 0
    return json.loads((project / "mcp" / "ui_state.json").read_text())["last_annotations"]


def _original_note(project):
    return append(
        project,
        {
            "type": "note",
            "text": "The inventory covers two regions",
            "turn_id": "original-turn",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )


def test_stop_hook_appends_a_sourced_correction_without_changing_the_original(project, monkeypatch):
    original = _original_note(project)
    book = project / "logbook.jsonl"
    before = book.read_bytes()
    (project / "inputs").mkdir()
    (project / "inputs" / "inventory.txt").write_text("Inventory covers three regions")
    sources = [{"path": "inputs/inventory.txt"}]
    corrected_text = "The inventory covers three regions"
    notice = _correction_turn(
        project,
        monkeypatch,
        {
            "target_id": original.id,
            "reason": "The pilot region is included",
            "changes": {"text": corrected_text},
            "citations": sources,
        },
        "Correct the inventory note: the pilot region is included.",
    )
    assert book.read_bytes().startswith(before)
    view = read_logbook(project)
    amendment = view.entries[-1]
    assert (amendment.type, amendment.target_id) == ("amendment", original.id)
    assert amendment.turn_id == "correction-turn"
    assert [citation.model_dump() for citation in amendment.citations] == sources
    assert view.entries[-2] == original
    assert view.by_id(original.id).entry.text == corrected_text
    assert notice["lines"] == ["amendment: The pilot region is included"]
    assert notice["rejections"] == []


@pytest.mark.parametrize(
    "target", [{}, {"target_id": None}, {"target_id": "f" * 32}, {"target_id": "inventory"}]
)
def test_stop_hook_asks_for_clarification_without_applying_ambiguous_corrections(
    project, monkeypatch, target
):
    _original_note(project)
    book = project / "logbook.jsonl"
    before = book.read_bytes()
    notice = _correction_turn(
        project,
        monkeypatch,
        {**target, "reason": "Correction requested", "changes": {"text": "Three regions"}},
        "Correct that note: three regions.",
    )
    assert book.read_bytes() == before
    assert notice["lines"] == []
    (rejection,) = notice["rejections"]
    assert "clarify which note" in rejection
