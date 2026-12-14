import importlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from drystone.ai.backends import (
    AICancelled,
    AIError,
    AnthropicAPIBackend,
    ClaudeCodeBackend,
    ImageAttachment,
    get_backend,
)
from drystone.ai.config import AIConfig


def test_get_backend_selects_configured_backend() -> None:
    assert isinstance(get_backend(AIConfig()), ClaudeCodeBackend)
    assert isinstance(get_backend(AIConfig(backend="anthropic-api")), AnthropicAPIBackend)


def test_claude_available_reports_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    ok, reason = ClaudeCodeBackend().available()
    assert not ok
    assert "your Claude Code" in reason


def test_claude_available_requires_logged_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    claude = tmp_path / "claude"
    claude.write_text("", encoding="utf-8")
    monkeypatch.setattr("shutil.which", lambda name: str(claude))

    def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        assert argv == [str(claude), "auth", "status"]
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        return SimpleNamespace(returncode=0, stdout=json.dumps({"loggedIn": False}), stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    ok, reason = ClaudeCodeBackend().available()
    assert not ok
    assert "run `claude` and sign in" in reason


def test_claude_complete_uses_safe_exact_argv_and_stdin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    claude = _fake_claude_script(
        tmp_path,
        "import json, os, sys\n"
        "prompt = sys.stdin.read()\n"
        "print(json.dumps({'result': json.dumps({'argv': sys.argv[1:], 'prompt': prompt, "
        "'cwd': os.getcwd()})}))\n",
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))

    result = json.loads(
        ClaudeCodeBackend(model="opus").complete(
            "sensitive prompt", system="system text", timeout=7
        )
    )

    assert result["argv"] == [
        "-p",
        "--output-format",
        "json",
        "--tools",
        "",
        "--no-session-persistence",
        "--strict-mcp-config",
        "--safe-mode",
        "--system-prompt",
        "system text",
        "--model",
        "opus",
    ]
    assert result["prompt"] == "sensitive prompt"
    assert result["cwd"] != str(Path.cwd())


@pytest.mark.parametrize("enabled", [False, True])
def test_claude_usage_log_opt_in(monkeypatch, tmp_path, enabled):
    log = tmp_path / "usage.jsonl"
    monkeypatch.delenv("DRYSTONE_USAGE_LOG", raising=False)
    if enabled:
        monkeypatch.setenv("DRYSTONE_USAGE_LOG", str(log))
    usage = {
        "input_tokens": 9,
        "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 18,
        "output_tokens": 3,
    }
    payload = {
        "result": "private response",
        "usage": usage,
        "modelUsage": {"claude-fixture": {"outputTokens": 872}},
    }
    claude = _fake_claude_script(tmp_path, f"print({json.dumps(payload)!r})\n")
    monkeypatch.setattr("shutil.which", lambda name: str(claude))

    before = time.time()
    for _ in range(2):
        assert ClaudeCodeBackend().complete("private prompt") == "private response"
    after = time.time()

    if not enabled:
        assert sorted(path.name for path in tmp_path.iterdir()) == ["claude"]
        return
    raw = log.read_text(encoding="utf-8")
    assert "private" not in raw
    rows = [json.loads(line) for line in raw.splitlines()]
    assert len(rows) == 2
    for row in rows:
        assert before <= row.pop("timestamp") <= after
        assert row == {"model": "claude-fixture", **usage}


def test_claude_usage_log_reports_unknown_fields(monkeypatch, tmp_path):
    log = tmp_path / "usage.jsonl"
    monkeypatch.setenv("DRYSTONE_USAGE_LOG", str(log))
    claude = _fake_claude_script(
        tmp_path, 'print(\'{"result":"private","usage":{"input_tokens":0}}\')\n'
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))
    assert ClaudeCodeBackend(model="custom").complete("prompt") == "private"

    row = json.loads(log.read_text(encoding="utf-8"))
    del row["timestamp"]
    assert row == {
        "model": "custom",
        "input_tokens": 0,
        "cache_creation_input_tokens": None,
        "cache_read_input_tokens": None,
        "output_tokens": None,
    }


def test_claude_image_attachment_falls_back_to_text_without_leaking_bytes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    claude = _fake_claude_script(
        tmp_path,
        "import json, sys\n"
        "prompt = sys.stdin.read()\n"
        "print(json.dumps({'result': json.dumps({'prompt': prompt, 'argv': sys.argv[1:]})}))\n",
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))
    attachment = ImageAttachment(
        bytes=b"private-image-payload", media_type="image/png", filename="shot.png"
    )

    assert ClaudeCodeBackend().supports_image_attachments is False
    assert AnthropicAPIBackend().supports_image_attachments is True
    result = json.loads(ClaudeCodeBackend().complete("prompt", attachments=(attachment,)))
    assert result["prompt"] == (
        "prompt\n\nImages were attached, but this backend cannot see them. "
        "Do not infer their contents."
    )
    assert "private-image-payload" not in result["prompt"]
    assert "shot.png" not in result["prompt"]
    assert result["argv"][result["argv"].index("--tools") + 1] == ""


def test_claude_subprocess_env_removes_api_tokens_and_keeps_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    claude = _fake_claude_script(
        tmp_path,
        "import json, os\n"
        "keys = ('ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'PATH')\n"
        "print(json.dumps({'result': json.dumps({key: os.environ.get(key) for key in keys})}))\n",
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "must-not-leak")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "must-not-leak")
    monkeypatch.setenv("PATH", "/safe/path")
    envs: list[dict[str, str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        envs.append(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout=json.dumps({"loggedIn": True}), stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    ok, _ = ClaudeCodeBackend().available()
    assert ok
    result = json.loads(ClaudeCodeBackend().complete("prompt"))
    assert result == {
        "ANTHROPIC_API_KEY": None,
        "ANTHROPIC_AUTH_TOKEN": None,
        "PATH": "/safe/path",
    }
    assert len(envs) == 1
    assert "ANTHROPIC_API_KEY" not in envs[0]
    assert "ANTHROPIC_AUTH_TOKEN" not in envs[0]
    assert envs[0]["PATH"] == "/safe/path"


@pytest.mark.parametrize(
    ("stdout", "exit_code", "stderr", "message"),
    [
        ("{}", 2, "x" * 5000, "Claude command failed"),
        (json.dumps({"is_error": True, "result": "bad"}), 0, "", "bad"),
        ("not json", 0, "", "Invalid JSON"),
    ],
)
def test_claude_complete_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    stdout: str,
    exit_code: int,
    stderr: str,
    message: str,
) -> None:
    claude = _fake_claude_script(
        tmp_path,
        "import sys\n"
        f"print({stdout!r})\n"
        f"print({stderr!r}, file=sys.stderr)\n"
        f"sys.exit({exit_code})\n",
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))

    with pytest.raises(AIError, match=message) as exc_info:
        ClaudeCodeBackend().complete("prompt")
    if exit_code:
        assert len(str(exc_info.value)) < 2100


@pytest.mark.parametrize("stdout", ["[]", '"x"', "null"])
def test_claude_complete_rejects_non_object_json_payloads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stdout: str
) -> None:
    claude = _fake_claude_script(tmp_path, f"print({stdout!r})\n")
    monkeypatch.setattr("shutil.which", lambda name: str(claude))

    with pytest.raises(AIError, match="Invalid JSON object"):
        ClaudeCodeBackend().complete("prompt")


def test_claude_complete_timeout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    claude = _fake_claude_script(tmp_path, "import time\ntime.sleep(30)\n")
    monkeypatch.setattr("shutil.which", lambda name: str(claude))

    with pytest.raises(AIError, match="timed out"):
        ClaudeCodeBackend().complete("prompt", timeout=0.3)


def _fake_claude_script(tmp_path: Path, body: str) -> Path:
    claude = tmp_path / "claude"
    claude.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
    claude.chmod(0o755)
    return claude


def test_claude_cancel_terminates_own_process_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pgid_file = tmp_path / "pgid"
    claude = _fake_claude_script(
        tmp_path,
        "import os, pathlib, sys, time\n"
        "sys.stdin.read()\n"
        f"ready = pathlib.Path({str(pgid_file)!r})\n"
        "pending = ready.with_suffix('.pending')\n"
        "pending.write_text(str(os.getpgrp()))\n"
        "pending.replace(ready)\n"
        "time.sleep(30)\n",
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))
    cancel = threading.Event()
    finished = threading.Event()

    def cancel_when_ready() -> None:
        while not pgid_file.exists():
            if finished.wait(0.01):
                return
        cancel.set()

    timer = threading.Timer(0.3, cancel_when_ready)
    timer.start()
    start = time.monotonic()
    try:
        with pytest.raises(AICancelled):
            ClaudeCodeBackend().complete("prompt", cancel=cancel, timeout=1.5)
    finally:
        finished.set()
        timer.join()
    assert time.monotonic() - start < 2
    pgid = int(pgid_file.read_text(encoding="utf-8"))
    assert pgid != os.getpgrp()
    with pytest.raises(ProcessLookupError):
        os.killpg(pgid, 0)


def test_claude_timeout_terminates_own_process_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pgid_file = tmp_path / "pgid"
    claude = _fake_claude_script(
        tmp_path,
        "import os, pathlib, sys, time\n"
        "sys.stdin.read()\n"
        f"pathlib.Path({str(pgid_file)!r}).write_text(str(os.getpgrp()))\n"
        "time.sleep(30)\n",
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))
    with pytest.raises(AIError, match="timed out"):
        ClaudeCodeBackend().complete("prompt", timeout=0.5)
    pgid = int(pgid_file.read_text(encoding="utf-8"))
    assert pgid != os.getpgrp()
    with pytest.raises(ProcessLookupError):
        os.killpg(pgid, 0)


def test_claude_prompt_replaces_defaults_and_isolates_customizations(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    claude = _fake_claude_script(
        tmp_path,
        "import json, sys\n"
        "prompt = sys.stdin.read()\n"
        "print(json.dumps({'result': json.dumps({'argv': sys.argv[1:], 'prompt': prompt})}))\n",
    )
    monkeypatch.setattr("shutil.which", lambda name: str(claude))
    result = json.loads(ClaudeCodeBackend().complete("private prompt", system="Spanish from Spain"))
    argv = result["argv"]
    assert argv[argv.index("--system-prompt") + 1] == "Spanish from Spain"
    assert "--append-system-prompt" not in argv
    assert "--safe-mode" in argv
    assert "--bare" not in argv
    assert "private prompt" not in argv
    assert result["prompt"] == "private prompt"


def test_claude_cancel_before_start_does_not_launch_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    claude = _fake_claude_script(tmp_path, "raise AssertionError('launched')\n")
    monkeypatch.setattr("shutil.which", lambda name: str(claude))
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(AICancelled):
        ClaudeCodeBackend().complete("prompt", cancel=cancel)


def test_anthropic_cancel_before_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    cancel = threading.Event()
    cancel.set()

    def unexpected_import(name: str) -> None:
        raise AssertionError("API client must not be loaded when already cancelled")

    monkeypatch.setattr(importlib, "import_module", unexpected_import)
    with pytest.raises(AICancelled):
        AnthropicAPIBackend().complete("prompt", cancel=cancel)


def test_anthropic_cancel_after_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    cancel = threading.Event()

    class FakeMessages:
        def create(self, **kwargs: object) -> SimpleNamespace:
            cancel.set()
            return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(text="answer")])

    class FakeClient:
        def __init__(self, api_key: str) -> None:
            self.messages = FakeMessages()

    monkeypatch.setattr(
        importlib, "import_module", lambda name: SimpleNamespace(Anthropic=FakeClient)
    )
    with pytest.raises(AICancelled):
        AnthropicAPIBackend().complete("prompt", cancel=cancel)


def test_anthropic_backend_missing_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str):
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(importlib, "import_module", missing)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")

    with pytest.raises(AIError, match=r"drystone\[ai\]"):
        AnthropicAPIBackend().complete("prompt")


def test_anthropic_backend_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    with pytest.raises(AIError, match="ANTHROPIC_API_KEY"):
        AnthropicAPIBackend().complete("prompt")


def test_anthropic_image_attachment_uses_base64_content_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    class FakeMessages:
        def create(self, **kwargs: object) -> SimpleNamespace:
            seen.update(kwargs)
            return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(text="answer")])

    class FakeClient:
        def __init__(self, api_key: str) -> None:
            self.messages = FakeMessages()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setattr(
        importlib, "import_module", lambda name: SimpleNamespace(Anthropic=FakeClient)
    )
    attachments = (
        ImageAttachment(bytes=b"\x89PNG", media_type="image/png", filename="one.png"),
        ImageAttachment(bytes=b"GIF89a", media_type="image/gif", filename="two.gif"),
    )

    assert (
        AnthropicAPIBackend().complete("prompt", system="rules", attachments=attachments)
        == "answer"
    )
    assert seen["system"] == "rules"
    assert seen["messages"] == [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "prompt"},
                {
                    "type": "image",
                    "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw=="},
                },
                {
                    "type": "image",
                    "source": {"type": "base64", "media_type": "image/gif", "data": "R0lGODlh"},
                },
            ],
        }
    ]


def test_anthropic_backend_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeMessages:
        def create(self, **kwargs: object) -> SimpleNamespace:
            assert kwargs["model"] == "claude-opus-5-5"
            assert kwargs["max_tokens"] == 16000
            assert kwargs["messages"] == [{"role": "user", "content": "prompt"}]
            assert kwargs["system"] == "system"
            return SimpleNamespace(stop_reason="refusal", content=[])

    class FakeClient:
        def __init__(self, api_key: str) -> None:
            assert api_key == "sk-ant-test"
            self.messages = FakeMessages()

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setattr(
        importlib, "import_module", lambda name: SimpleNamespace(Anthropic=FakeClient)
    )

    with pytest.raises(AIError, match="refused"):
        AnthropicAPIBackend().complete("prompt", system="system")
