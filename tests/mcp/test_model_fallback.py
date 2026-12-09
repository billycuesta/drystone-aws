import io
import json

import pytest

from drystone.mcp.scribe import hook
from drystone.mcp.ui_state import write_ui_state
from drystone.project.store import create_project
from tests.mcp.test_answering_models import _assistant, _user
from tests.mcp.test_scribe_extract import _backend
from tests.project.test_project_store import make_project

_FALLBACK = {
    "type": "system",
    "subtype": "model_refusal_fallback",
    "originalModel": "claude-sonnet-5-5",
    "fallbackModel": "claude-sonnet-5",
    "scope": "session",
    "apiRefusalCategory": "cyber",
}
_EXPECTED = {
    "original_model": "claude-sonnet-5-5",
    "fallback_model": "claude-sonnet-5",
    "scope": "session",
    "category": "cyber",
}
_PRIVATE = {
    "content": "Private system notice",
    "apiRefusalExplanation": "Private refusal explanation",
    "requestId": "req_private_fallback",
    "refusedUserMessageUuid": "private-message-uuid",
    "apiRefusalCyberVerification": "private-verification-state",
}


@pytest.fixture
def project(tmp_path, monkeypatch):
    directory = create_project(make_project(), base=tmp_path)
    monkeypatch.setenv("DRYSTONE_PROJECT", directory.name)
    monkeypatch.setenv("DRYSTONE_PROJECTS_DIR", str(tmp_path))
    monkeypatch.setattr(hook, "_detach", lambda _: None)
    return directory


def _stop(project, rows, session="fixture-session"):
    # The transcript is input only; assert on files Drystone itself wrote.
    transcript = project.parent / "fallback-fixture.jsonl"
    transcript.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    payload = {"hook_event_name": "Stop", "session_id": session, "transcript_path": str(transcript)}
    assert hook.run_hook("stop", io.StringIO(json.dumps(payload))) == 0


def _state(project):
    return json.loads((project / "mcp" / "ui_state.json").read_text(encoding="utf-8"))


def test_stop_publishes_only_four_fallback_fields_before_extraction(project, monkeypatch):
    _stop(
        project,
        [
            _user("switch", "Review the scope."),
            _assistant("claude-sonnet-5-5"),
            {**_FALLBACK, **_PRIVATE},
            _assistant("claude-sonnet-5"),
        ],
    )
    state = _state(project)
    assert state["model_fallback"] == _EXPECTED
    assert state["model_fallback_session_id"] == "fixture-session"
    archive = json.loads((project / "mcp" / "turns.jsonl").read_text(encoding="utf-8"))
    assert archive["model_fallback"] == _EXPECTED

    backend = _backend({"kind": "note", "text": "Scope reviewed."})
    monkeypatch.setattr(hook, "_ConfiguredExtractor", lambda: backend)
    assert hook.run_hook("extract", io.StringIO()) == 0
    assert len(backend.calls) == 1
    assert _state(project)["model_fallback"] == _EXPECTED
    for path in [project / "logbook.jsonl", *(project / "mcp").glob("*.json*")]:
        stored = path.read_text(encoding="utf-8")
        for field, value in _PRIVATE.items():
            assert field not in stored
            assert value not in stored


def test_later_turns_keep_fallback_but_a_new_session_has_none(project):
    earlier = [_user("switch", "First turn."), _FALLBACK, _assistant("claude-sonnet-5")]
    _stop(project, earlier)
    _stop(project, [*earlier, _user("later", "Next turn."), _assistant("claude-sonnet-5")])
    write_ui_state(project)
    assert _state(project)["model_fallback"] == _EXPECTED
    latest = (project / "mcp" / "turns.jsonl").read_text(encoding="utf-8").splitlines()[-1]
    assert "model_fallback" not in json.loads(latest)

    _stop(project, [_user("fresh", "Fresh session."), _assistant("claude-sonnet-5-5")], "fresh")
    write_ui_state(project)
    assert "model_fallback" not in _state(project)
    assert "model_fallback_session_id" not in _state(project)


def test_only_valid_events_in_the_latest_main_turn_are_captured(project):
    _stop(
        project,
        [
            _user("old", "Previous turn."),
            _FALLBACK,
            _user("latest", "Latest turn."),
            {**_FALLBACK, "isSidechain": True},
            {**_FALLBACK, "isMeta": True},
            {**_FALLBACK, "type": "assistant"},
            {**_FALLBACK, "fallbackModel": ["invalid"]},
            {**_FALLBACK, "originalModel": "model\nwith prose"},
            _assistant("claude-sonnet-5"),
        ],
    )
    write_ui_state(project)
    assert "model_fallback" not in _state(project)
    assert "model_fallback" not in (project / "mcp" / "turns.jsonl").read_text(encoding="utf-8")


def test_latest_fallback_wins_and_missing_category_is_not_guessed(project):
    local = {**_FALLBACK, "scope": "local", "apiRefusalCategory": None}
    _stop(
        project,
        [_user("switch", "First turn."), _FALLBACK, local, _assistant("claude-sonnet-5")],
    )
    assert _state(project)["model_fallback"] == {**_EXPECTED, "scope": "local", "category": None}
