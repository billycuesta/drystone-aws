"""Build the outbound crash report from code and runtime metadata only."""

from __future__ import annotations

import platform
import re
import sys
from pathlib import Path
from typing import Any

_PACKAGE_ROOT = Path(__file__).absolute().parents[1]
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
_MODULE = re.compile(rf"{_IDENTIFIER.pattern}(?:\.{_IDENTIFIER.pattern})*")
_OS_RELEASE = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_OS_NAMES = frozenset({"Darwin", "FreeBSD", "Linux", "Windows"})

# CrashContext.command is derived from argv, and the log API accepts arbitrary strings.
# Only emit labels defined by the CLI and its run-log writers, not user-supplied lookalikes.
_COMMANDS = frozenset(
    {"ai", "audit", "capture", "framework", "hook", "logs", "mcp", "project", "snapshot", "verify"}
)
_EVENTS = frozenset({"aws_call", "collector", "exception", "run_end", "run_start"})
_LEVELS = frozenset({"debug", "info", "warning", "error", "critical"})


def _label(value: object, allowed: frozenset[str]) -> str:
    return value if isinstance(value, str) and value in allowed else "unknown"


def _traceback_frames(exc: BaseException) -> tuple[list[str], str | None]:
    frames: list[str] = []
    last_internal = None
    tb = exc.__traceback__
    while tb is not None:
        frame = tb.tb_frame
        code = frame.f_code
        name = frame.f_globals.get("__name__")
        module = sys.modules.get(name) if isinstance(name, str) else None
        if (
            module is not None
            and vars(module) is frame.f_globals
            and isinstance(name, str)
            and _MODULE.fullmatch(name)
        ):
            top = name.split(".", 1)[0]
            source = _PACKAGE_ROOT.joinpath(*name.split(".")[1:])
            if top == "drystone" and Path(code.co_filename) in {
                source.with_suffix(".py"),
                source / "__init__.py",
            }:
                function = code.co_name
                if not _IDENTIFIER.fullmatch(function) and function not in {"<module>", "<lambda>"}:
                    function = "unknown"
                frames.append(f"{name}.{function}:{tb.tb_lineno}")
                last_internal = name
            elif top != "drystone" and hasattr(sys.modules.get(top), "__path__"):
                frames.append(top)
            else:
                frames.append("external")
        else:
            frames.append("external")
        tb = tb.tb_next
    return frames, last_internal


def render_shared_report(
    exc: BaseException,
    *,
    version: str,
    python: str,
    os_name: str,
    command: str | None,
    events: list[dict[str, Any]],
) -> tuple[str, str]:
    """Return the report and its issue title, without reading any free-text fields."""
    exc_module = type(exc).__module__
    if not isinstance(exc_module, str) or not _MODULE.fullmatch(exc_module):
        exc_module = "unknown"
    exc_name = type(exc).__name__
    if not _IDENTIFIER.fullmatch(exc_name):
        exc_name = "UnknownException"
    frames, last_internal = _traceback_frames(exc)
    default_module = "drystone.cli.main" if exc_module == "builtins" else exc_module
    title_module = last_internal or default_module
    title = f"crash: {exc_name} in {title_module}"

    # Do not publish local kernel build suffixes.
    release = _OS_RELEASE.match(platform.release())
    os_version = release[0] if release else "unknown"
    traceback_rows = "\n".join(f"- `{frame}`" for frame in frames) or "None."
    event_rows = (
        "\n".join(
            f"- `{_label(event.get('event'), _EVENTS)}` ({_label(event.get('level'), _LEVELS)})"
            for event in events
        )
        or "None."
    )
    report = (
        "# Shared crash report\n\n"
        f"Exception: `{exc_name}` (module: `{exc_module}`)\n\n"
        f"Drystone: `{version}`\n"
        f"Python: `{python}`\n"
        f"OS: `{_label(os_name, _OS_NAMES)} {os_version}`\n"
        f"Command: `{_label(command, _COMMANDS)}`\n\n"
        "## Traceback\n\n"
        f"{traceback_rows}\n\n"
        "## Recent run-log events\n\n"
        f"{event_rows}\n"
    )
    return report, title
