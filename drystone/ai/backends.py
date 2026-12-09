"""AI backend adapters.

Imports here are deliberately from the standard library only; optional network
clients are imported lazily inside backend methods.
"""

from __future__ import annotations

import base64
import importlib
import json
import os
import selectors
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from drystone.ai.config import AIConfig

STDERR_LIMIT = 2000
STDOUT_LIMIT = 4 * 1024 * 1024
POLL_INTERVAL = 0.1
KILL_GRACE = 0.2
ANTHROPIC_DEFAULT_MODEL = "claude-opus-5-5"


class AIError(RuntimeError):
    """Typed error raised by AI backends."""


class AICancelled(AIError):
    """The completion was cancelled before its result could be used."""


@dataclass(frozen=True)
class ImageAttachment:
    """Internal image payload passed to a backend; filename is not sent to the model."""

    bytes: bytes
    media_type: str
    filename: str


class AIBackend(Protocol):
    """Common interface for AI backends."""

    name: str

    @property
    def supports_image_attachments(self) -> bool:
        """Whether image bytes can be sent to the model by this backend."""

    def available(self) -> tuple[bool, str]:
        """Return availability and a human-readable reason."""

    def complete(
        self,
        prompt: str,
        *,
        system: str | None = None,
        timeout: float = 120,
        attachments: tuple[ImageAttachment, ...] = (),
        cancel: threading.Event | None = None,
    ) -> str:
        """Return a completion for prompt, with optional image attachments."""


def _truncate(text: str) -> str:
    if len(text) <= STDERR_LIMIT:
        return text
    return text[:STDERR_LIMIT] + "…"


def _claude_subscription_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("ANTHROPIC_API_KEY", None)
    env.pop("ANTHROPIC_AUTH_TOKEN", None)
    return env


def _check_cancel(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise AICancelled("Claude completion cancelled")


def _terminate_group(process: subprocess.Popen[bytes]) -> None:
    """Reap the leader and kill any children that survived its termination."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=KILL_GRACE)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def _collect_output(
    process: subprocess.Popen[bytes], prompt: str, timeout: float, cancel: threading.Event | None
) -> tuple[str, str]:
    """Pump stdin and both pipes without blocking cancellation or buffering unbounded output."""
    deadline = time.monotonic() + timeout
    input_data = prompt.encode("utf-8")
    position = 0
    stdout = bytearray()
    stderr = bytearray()
    with selectors.DefaultSelector() as selector:
        assert process.stdin is not None
        assert process.stdout is not None
        assert process.stderr is not None
        for pipe, event in (
            (process.stdin, selectors.EVENT_WRITE),
            (process.stdout, selectors.EVENT_READ),
            (process.stderr, selectors.EVENT_READ),
        ):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, event)
        if not input_data:
            selector.unregister(process.stdin)
            process.stdin.close()
        while selector.get_map():
            _check_cancel(cancel)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AIError(f"Claude completion timed out after {timeout} seconds")
            for key, _ in selector.select(min(POLL_INTERVAL, remaining)):
                pipe = key.fileobj
                if pipe is process.stdin:
                    try:
                        written = os.write(pipe.fileno(), input_data[position : position + 65536])
                    except BrokenPipeError:
                        written = len(input_data) - position
                    position += written
                    if position >= len(input_data):
                        selector.unregister(pipe)
                        pipe.close()
                else:
                    chunk = os.read(pipe.fileno(), 65536)
                    if not chunk:
                        selector.unregister(pipe)
                        pipe.close()
                    elif pipe is process.stdout:
                        if len(stdout) + len(chunk) > STDOUT_LIMIT:
                            raise AIError("Claude command output exceeded the limit")
                        stdout.extend(chunk)
                    elif len(stderr) < STDERR_LIMIT:
                        stderr.extend(chunk[: STDERR_LIMIT - len(stderr)])
        _check_cancel(cancel)
        if time.monotonic() >= deadline and process.poll() is None:
            raise AIError(f"Claude completion timed out after {timeout} seconds")
        process.wait(timeout=max(0, deadline - time.monotonic()))
    _check_cancel(cancel)
    return stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace")


def _append_claude_usage(path: str, stdout: str, requested_model: str | None) -> None:
    """Append metadata only, including unknown counters for a failed CLI attempt."""
    try:
        payload = json.loads(stdout)
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        payload = {}
    by_model = payload.get("modelUsage")
    if isinstance(by_model, dict) and by_model:
        model = next(iter(by_model)) if len(by_model) == 1 else None
    else:
        model = requested_model
    usage = payload.get("usage")
    row = {"timestamp": time.time(), "model": model}
    for key in (
        "input_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
        "output_tokens",
    ):
        value = usage.get(key) if isinstance(usage, dict) else None
        row[key] = value if type(value) is int and value >= 0 else None
    data = (json.dumps(row) + "\n").encode("utf-8")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if os.write(fd, data) != len(data):
                raise OSError("short usage log write")
        finally:
            os.close(fd)
    except OSError as exc:
        raise AIError("Could not append Claude usage metadata") from exc


@dataclass(frozen=True)
class ClaudeCodeBackend:
    """Backend using the user's Claude subscription through their Claude Code CLI."""

    model: str | None = None
    name: str = "claude-code"

    @property
    def supports_image_attachments(self) -> bool:
        return False

    def _claude_path(self) -> str | None:
        found = shutil.which("claude")
        if not found:
            return None
        return found if Path(found).is_file() else None

    def available(self) -> tuple[bool, str]:
        claude = self._claude_path()
        if not claude:
            return False, "Install your Claude Code CLI and sign in with your Claude subscription."
        try:
            completed = subprocess.run(
                [claude, "auth", "status"],
                capture_output=True,
                text=True,
                timeout=10,
                env=_claude_subscription_env(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"Could not check your Claude Code sign-in status: {exc}"
        if completed.returncode != 0:
            return False, "run `claude` and sign in with your Claude subscription."
        try:
            logged_in = bool(json.loads(completed.stdout).get("loggedIn"))
        except (json.JSONDecodeError, AttributeError):
            return False, (
                "Could not read your Claude Code sign-in status. Run `claude` and sign in."
            )
        if not logged_in:
            return False, "run `claude` and sign in with your Claude subscription."
        return True, "Your Claude Code is signed in."

    def complete(
        self,
        prompt: str,
        *,
        system: str | None = None,
        timeout: float = 120,
        attachments: tuple[ImageAttachment, ...] = (),
        cancel: threading.Event | None = None,
    ) -> str:
        _check_cancel(cancel)
        if attachments:
            # CLI print mode with tools disabled has no documented image transport.
            # Never pass image bytes or paths to a CLI that cannot read them.
            prompt += (
                "\n\nImages were attached, but this backend cannot see them. "
                "Do not infer their contents."
            )
        claude = self._claude_path()
        if not claude:
            raise AIError("Your Claude Code CLI was not found on PATH.")
        argv = [
            claude,
            "-p",
            "--output-format",
            "json",
            "--tools",
            "",
            "--no-session-persistence",
            "--strict-mcp-config",
            "--safe-mode",
        ]
        if system:
            argv.extend(["--system-prompt", system])
        if self.model:
            argv.extend(["--model", self.model])
        stdout = ""
        try:
            with tempfile.TemporaryDirectory(prefix="drystone-ai-") as cwd:
                _check_cancel(cancel)
                process = subprocess.Popen(
                    argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=cwd,
                    env=_claude_subscription_env(),
                    start_new_session=True,
                )
                try:
                    stdout, stderr = _collect_output(process, prompt, timeout, cancel)
                except BaseException:
                    _terminate_group(process)
                    raise
                finally:
                    for pipe in (process.stdin, process.stdout, process.stderr):
                        if pipe is not None:
                            pipe.close()
        except subprocess.TimeoutExpired as exc:
            raise AIError(f"Claude completion timed out after {timeout} seconds") from exc
        except OSError as exc:
            raise AIError(f"Could not run your Claude Code CLI: {exc}") from exc
        finally:
            if usage_log := os.environ.get("DRYSTONE_USAGE_LOG"):
                _append_claude_usage(usage_log, stdout, self.model)
        _check_cancel(cancel)
        if process.returncode != 0:
            raise AIError(
                f"Claude command failed with exit {process.returncode}: {_truncate(stderr)}"
            )
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise AIError(f"Invalid JSON from Claude command: {exc}") from exc
        if not isinstance(payload, dict):
            raise AIError("Invalid JSON object from Claude command")
        result = payload.get("result")
        if payload.get("is_error"):
            raise AIError(str(result or "Claude command returned an error"))
        if not isinstance(result, str):
            raise AIError("Claude command response did not include a text result")
        _check_cancel(cancel)
        return result


@dataclass(frozen=True)
class AnthropicAPIBackend:
    """Backend using Anthropic's API and ANTHROPIC_API_KEY from the environment."""

    model: str | None = None
    name: str = "anthropic-api"

    @property
    def supports_image_attachments(self) -> bool:
        return True

    def available(self) -> tuple[bool, str]:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return False, "Set ANTHROPIC_API_KEY to use the Claude API backend."
        try:
            importlib.import_module("anthropic")
        except ModuleNotFoundError:
            return False, "Install the optional dependency with drystone[ai]."
        return True, "Claude API backend is configured."

    def complete(
        self,
        prompt: str,
        *,
        system: str | None = None,
        timeout: float = 120,
        attachments: tuple[ImageAttachment, ...] = (),
        cancel: threading.Event | None = None,
    ) -> str:
        _check_cancel(cancel)
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise AIError("ANTHROPIC_API_KEY is required for the Claude API backend.")
        try:
            anthropic = importlib.import_module("anthropic")
        except ModuleNotFoundError as exc:
            raise AIError("Install the optional dependency with drystone[ai].") from exc
        try:
            client = anthropic.Anthropic(api_key=api_key)
            content: str | list[dict[str, object]] = prompt
            if attachments:
                content = [{"type": "text", "text": prompt}]
                content.extend(
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": attachment.media_type,
                            "data": base64.b64encode(attachment.bytes).decode("ascii"),
                        },
                    }
                    for attachment in attachments
                )
            kwargs: dict[str, object] = {
                "model": self.model or ANTHROPIC_DEFAULT_MODEL,
                "max_tokens": 16000,
                "messages": [{"role": "user", "content": content}],
                "timeout": timeout,
            }
            if system:
                kwargs["system"] = system
            _check_cancel(cancel)
            response = client.messages.create(**kwargs)
        except AICancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - optional SDK exception hierarchy varies by version
            raise AIError(f"Claude API request failed: {exc}") from exc
        _check_cancel(cancel)
        if getattr(response, "stop_reason", None) == "refusal":
            raise AIError("Claude API refused the request.")
        parts: list[str] = []
        for block in getattr(response, "content", []) or []:
            text = getattr(block, "text", None)
            if isinstance(text, str):
                parts.append(text)
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        if not parts:
            raise AIError("Claude API response did not include text content.")
        _check_cancel(cancel)
        return "".join(parts)


def get_backend(config: AIConfig) -> AIBackend:
    """Create the configured backend."""

    if config.backend == "anthropic-api":
        return AnthropicAPIBackend(model=config.model)
    return ClaudeCodeBackend(model=config.model)
