import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from drystone.bench import quota
from drystone.mcp.launcher import build_launch
from drystone.project.store import create_project
from tests.project.test_project_store import make_project

SESSION = "74f41930-5774-42d7-aafd-e3b005a80393"
FIELDS = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")


def tokens(*counts):
    return dict(zip(FIELDS, counts, strict=True))


def jsonl(rows):
    return "".join(json.dumps(row) + "\n" for row in rows)


@pytest.fixture
def project(tmp_path):
    return create_project(make_project(), base=tmp_path / "projects")


@pytest.fixture
def streams():
    def message(id, usage=None):
        data = {"id": id, "model": "claude-sonnet-fixture", "content": [{"text": "private answer"}]}
        if usage is not None:
            data["usage"] = usage
        return {"type": "assistant", "session_id": SESSION, "message": data}

    def result(usage=None):
        event = {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "session_id": SESSION,
        }
        if usage is not None:
            event["usage"] = usage
        return event

    first_message = message("msg-1", tokens(10, 20, 30, 40))
    return [
        jsonl(
            [
                {"type": "system", "subtype": "init", "session_id": SESSION},
                first_message,
                message("msg-1"),  # Another content block for the same billed message.
                {"type": "user", "message": {"usage": tokens(999, 999, 999, 999)}},
                message("msg-2", tokens(4, 0, 60, 3)),
                result(tokens(14, 20, 90, 1483)),
            ]
        ),
        jsonl([message("msg-3", {"output_tokens": 9}), result({"output_tokens": 1635})]),
        jsonl([message("msg-4", tokens(2, 0, 60, 7)), result()]),
    ]


def test_quota_command_resumes_and_measures_turns(monkeypatch, tmp_path, project, streams):
    questions = tmp_path / "questions.json"
    questions.write_text(json.dumps(["private question 1", "private question 2", "¿Pregunta 3?"]))
    output = tmp_path / "result.json"
    launch = build_launch(project.name, project.parent)
    archived = project / "mcp" / "turns.jsonl"
    state = project / "mcp" / "scribe_state.jsonl"
    phase = 0
    pending = None
    times = iter((100, 120, 200, 220, 300, 320))
    usage_logs = set()

    def finish_extraction(_):
        nonlocal pending
        assert pending is not None
        turn_id, usage_log, log_rows = pending
        with usage_log.open("a", encoding="utf-8") as handle:
            handle.write(jsonl(log_rows))
        with state.open("a", encoding="utf-8") as handle:
            handle.write(jsonl([{"turn_id": turn_id, "status": "annotated"}]))
        pending = None

    def fake_run(argv, *, cwd, env, input, **kwargs):
        nonlocal phase, pending
        assert pending is None, "must wait for the previous detached Stop worker"
        assert argv[: len(launch.argv)] == launch.argv
        assert cwd == project
        assert "-p" in argv
        assert "--verbose" in argv
        assert argv[argv.index("--output-format") + 1] == "stream-json"
        denied = argv[argv.index("--disallowedTools") + 1].split(",")
        assert set(denied) >= {
            "WebSearch",
            "WebFetch",
            "mcp__drystone__aws_run",
            "mcp__drystone__snapshot_inventory",
            "mcp__drystone__snapshot_full",
            "mcp__drystone__snapshot_retry",
        }
        assert json.loads(launch.config_path.read_text()) == launch.config
        assert env["DRYSTONE_PROJECT"] == project.name
        assert env["DRYSTONE_PROJECTS_DIR"] == str(project.parent)
        assert env["DRYSTONE_PYTHON"] == launch.config["mcpServers"]["drystone"]["command"]
        assert env["PYTHONPATH"] == launch.config["mcpServers"]["drystone"]["env"]["PYTHONPATH"]
        assert input == json.loads(questions.read_text())[phase]
        if phase == 0:
            assert "--resume" not in argv
        else:
            assert argv[argv.index("--resume") + 1] == SESSION
        log = Path(env["DRYSTONE_USAGE_LOG"])
        assert log.is_absolute()
        usage_logs.add(log)
        model = {"model": "scribe-fixture"}
        rows = [
            [
                {"timestamp": 99, **model, **tokens(99, 99, 99, 99)},
                {"timestamp": 100, **model, **tokens(1, 2, 3, 4)},
                {"timestamp": 119, **model, **tokens(2, 4, 6, 8)},
                {"timestamp": 120, **model, **tokens(99, 99, 99, 99)},
            ],
            [{"timestamp": 205, **model, **tokens(5, None, 7, 8)}],
            [],
        ][phase]
        turn_id = f"fixture-turn-{phase}"
        archived.parent.mkdir(exist_ok=True)
        with archived.open("a", encoding="utf-8") as handle:
            handle.write(jsonl([{"turn_id": turn_id, "session_id": SESSION}]))
        pending = (turn_id, log, rows)  # Stop returned; worker hasn't written its usage yet.
        stdout = streams[phase]
        phase += 1
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(
        quota,
        "time",
        SimpleNamespace(time=lambda: next(times), monotonic=lambda: 0, sleep=finish_extraction),
    )
    monkeypatch.setattr(quota.subprocess, "run", fake_run)

    assert (
        quota.main(
            [
                project.name,
                "--projects-dir",
                str(project.parent),
                "--questions",
                str(questions),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert phase == 3
    assert pending is None
    assert len(usage_logs) == 1
    assert all(not log.exists() for log in usage_logs)
    assert output.stat().st_mode & 0o777 == 0o600
    raw = output.read_text()
    assert "private" not in raw
    document = json.loads(raw)
    assert document == {
        "version": 1,
        "session_id": SESSION,
        "turns": [
            {
                "question_index": 1,
                "source": "main",
                "model": "claude-sonnet-fixture",
                **tokens(14, 20, 90, 1483),
            },
            {
                "question_index": 1,
                "source": "scribe",
                "model": "scribe-fixture",
                **tokens(3, 6, 9, 12),
            },
            {
                "question_index": 2,
                "source": "main",
                "model": "claude-sonnet-fixture",
                **tokens(None, None, None, 1635),
            },
            {
                "question_index": 2,
                "source": "scribe",
                "model": "scribe-fixture",
                **tokens(5, None, 7, 8),
            },
            {
                "question_index": 3,
                "source": "main",
                "model": "claude-sonnet-fixture",
                **tokens(None, None, None, None),
            },
            {"question_index": 3, "source": "scribe", "model": None, **tokens(0, 0, 0, 0)},
        ],
        "question_totals": [
            {"question_index": 1, **tokens(17, 26, 99, 1495)},
            {"question_index": 2, **tokens(None, None, None, 1643)},
            {"question_index": 3, **tokens(None, None, None, None)},
        ],
        "totals_by_source": {
            "main": tokens(None, None, None, None),
            "scribe": tokens(8, None, 16, 20),
        },
    }


def test_quota_command_does_not_report_zero_if_stop_never_finishes(
    monkeypatch, tmp_path, project, streams, capsys
):
    questions = tmp_path / "questions.json"
    questions.write_text('["question"]', encoding="utf-8")
    output = tmp_path / "result.json"
    monkeypatch.setattr(
        quota.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=streams[0]),
    )
    times = iter((0, 1))
    monkeypatch.setattr(
        quota, "time", SimpleNamespace(time=lambda: 100, monotonic=lambda: next(times))
    )

    assert (
        quota.main(
            [
                project.name,
                "--projects-dir",
                str(project.parent),
                "--questions",
                str(questions),
                "--output",
                str(output),
                "--timeout",
                "1",
            ]
        )
        == 1
    )
    assert "scribe did not finish" in capsys.readouterr().err
    assert not output.exists()


@pytest.fixture
def terminal_usage_stream():
    def make(usage, model_usage):
        def message(message_id, model, content_type, counts):
            return {
                "type": "assistant",
                "session_id": SESSION,
                "message": {
                    "id": message_id,
                    "model": model,
                    "content": [{"type": content_type}],
                    "usage": counts,
                },
            }

        sonnet = "claude-sonnet-fixture"
        haiku = "claude-haiku-fixture"
        events = [
            message("msg-1", sonnet, "thinking", tokens(10, 20, 30, 1)),
            message("msg-1", sonnet, "text", tokens(10, 20, 30, 13)),
        ]
        result = {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "session_id": SESSION,
            "usage": usage,
        }
        if model_usage is not None:
            events.append(message("msg-2", haiku, "text", tokens(4, 0, 60, 38)))
            result["modelUsage"] = model_usage
        return jsonl([*events, result])

    return make


@pytest.mark.parametrize(
    ("usage", "model_usage", "expected"),
    [
        pytest.param(
            tokens(10, 20, 30, 1483),
            None,
            {"claude-sonnet-fixture": tokens(10, 20, 30, 1483)},
            id="terminal-totals",
        ),
        pytest.param(
            tokens(14, 20, 90, 3118),
            {
                "claude-sonnet-fixture": {
                    "inputTokens": 10,
                    "cacheCreationInputTokens": 20,
                    "cacheReadInputTokens": 30,
                    "outputTokens": 1483,
                },
                "claude-haiku-fixture": {
                    "inputTokens": 4,
                    "cacheCreationInputTokens": 0,
                    "cacheReadInputTokens": 60,
                    "outputTokens": 1635,
                },
            },
            {
                "claude-sonnet-fixture": tokens(10, 20, 30, 1483),
                "claude-haiku-fixture": tokens(4, 0, 60, 1635),
            },
            id="two-models",
        ),
        pytest.param(
            {"input_tokens": 10, "cache_creation_input_tokens": 20, "cache_read_input_tokens": 30},
            None,
            {"claude-sonnet-fixture": tokens(10, 20, 30, None)},
            id="missing-output",
        ),
    ],
)
def test_quota_command_reads_terminal_usage(
    monkeypatch, tmp_path, project, terminal_usage_stream, usage, model_usage, expected
):
    questions = tmp_path / "questions.json"
    questions.write_text('["question"]', encoding="utf-8")
    output = tmp_path / "result.json"

    def fake_run(*args, **kwargs):
        mcp = project / "mcp"
        mcp.mkdir(exist_ok=True)
        (mcp / "turns.jsonl").write_text(
            jsonl([{"turn_id": "fixture-turn", "session_id": SESSION}]), encoding="utf-8"
        )
        (mcp / "scribe_state.jsonl").write_text(
            jsonl([{"turn_id": "fixture-turn", "status": "annotated"}]), encoding="utf-8"
        )
        return SimpleNamespace(returncode=0, stdout=terminal_usage_stream(usage, model_usage))

    monkeypatch.setattr(quota.subprocess, "run", fake_run)
    assert (
        quota.main(
            [
                project.name,
                "--projects-dir",
                str(project.parent),
                "--questions",
                str(questions),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    document = json.loads(output.read_text(encoding="utf-8"))
    assert [row for row in document["turns"] if row["source"] == "main"] == [
        {"question_index": 1, "source": "main", "model": model, **counts}
        for model, counts in expected.items()
    ]
