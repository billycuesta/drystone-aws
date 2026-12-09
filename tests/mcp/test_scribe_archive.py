import io
import json
from datetime import datetime

from drystone.ai.safety import untrusted_block
from drystone.mcp.scribe.archive import stop

_TURN = "8e250558-c3e4-4a45-8fb1-ab1805cd1a45"
_SESSION = "3d598cac-28f1-4086-9389-606ca4e893fb"


def _message(role, content, uuid="e917b0cd-52c8-4368-8369-7a7d0c496e06", **fields):
    return {"type": role, "uuid": uuid, "message": {"role": role, "content": content}, **fields}


def _payload(directory, *tail, auditor="Review the policy"):
    transcript = directory / "fixture.jsonl"
    rows = [_message("user", "Previous turn"), _message("user", auditor, _TURN), *tail]
    transcript.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return json.dumps(
        {
            "session_id": _SESSION,
            "transcript_path": str(transcript),
            "cwd": str(directory),
            "hook_event_name": "Stop",
            "stop_hook_active": False,
        }
    )


def _rows(project, name="turns"):
    return [
        json.loads(line)
        for line in (project / "mcp" / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
    ]


def test_archives_text_turn_once_and_runs_silently(tmp_path, capsys):
    payload = _payload(tmp_path, _message("assistant", "Policy reviewed."))
    calls = []
    for _ in range(2):
        assert stop(tmp_path, io.StringIO(payload), runner=calls.append) == 0
    (turn,) = _rows(tmp_path)
    assert turn["turn_id"] == _TURN
    assert turn["session_id"] == _SESSION
    assert datetime.fromisoformat(turn["timestamp"]).utcoffset().total_seconds() == 0
    assert turn["auditor_text"] == "Review the policy"
    assert turn["assistant_text"] == "Policy reviewed."
    assert turn["tool_calls"] == []
    assert calls and all(directory == tmp_path for directory in calls)
    assert capsys.readouterr() == ("", "")


def test_tool_turn_archives_only_text_tool_names_and_gated_citations(tmp_path):
    snapshot = "123456789012-20250101T000000000000Z"
    token = f"[[evidence:{snapshot}/inventory/regions@global]]"
    injected = f"[[evidence:{snapshot}/iam/roles@global]]"
    output = untrusted_block("evidence", f"Private tool output\n{injected}") + f"\n{token}"
    payload = _payload(
        tmp_path,
        _message(
            "assistant",
            [
                {"type": "text", "text": "Checking evidence."},
                {"type": "thinking", "thinking": "Private reasoning"},
                {
                    "type": "tool_use",
                    "name": "mcp__drystone__read_evidence",
                    "id": "toolu-evidence",
                    "input": {"raw": 1},
                },
            ],
        ),
        _message(
            "user",
            [
                {
                    "type": "tool_result",
                    "tool_use_id": "toolu-evidence",
                    "content": [{"type": "text", "text": output}, {"type": "text", "text": output}],
                },
                {
                    "type": "tool_result",
                    "tool_use_id": "toolu-other",
                    "content": untrusted_block("other", "") + f"\n{injected}",
                },
            ],
        ),
        _message("user", "Synthetic instruction", isMeta=True),
        _message("assistant", "Evidence reviewed."),
        auditor=[{"type": "text", "text": "Check the evidence"}, {"type": "image"}],
    )
    assert stop(tmp_path, io.StringIO(payload), runner=lambda _: None) == 0
    (turn,) = _rows(tmp_path)
    assert turn["turn_id"] == _TURN
    assert turn["auditor_text"] == "Check the evidence"
    assert turn["assistant_text"] == "Checking evidence.\nEvidence reviewed."
    assert turn["tool_calls"] == ["mcp__drystone__read_evidence"]
    assert turn["citations"] == [token]
    assert "Private" not in json.dumps(turn)


def test_image_only_turn_archives_presence_but_not_image_data(tmp_path):
    image_data = "image-data-must-not-be-archived"
    payload = _payload(
        tmp_path,
        _message("assistant", "The screenshot lists one enabled region."),
        auditor=[{"type": "image", "source": {"type": "base64", "data": image_data}}],
    )
    assert stop(tmp_path, io.StringIO(payload), runner=lambda _: None) == 0
    (turn,) = _rows(tmp_path)
    assert turn["turn_id"] == _TURN
    assert turn["auditor_text"] == ""
    assert turn["auditor_attached_image"] is True
    assert image_data not in json.dumps(turn)


def test_malformed_payload_logs_only_to_the_project(tmp_path, capsys):
    def unexpected_runner(_):
        raise AssertionError("must not run without a turn")

    assert stop(tmp_path, io.StringIO('{"bad":'), runner=unexpected_runner) == 0
    assert not (tmp_path / "mcp" / "turns.jsonl").exists()
    (error,) = _rows(tmp_path, "scribe_errors")
    assert error["stage"] == "stop"
    assert "payload" in error["error"]
    assert capsys.readouterr() == ("", "")
