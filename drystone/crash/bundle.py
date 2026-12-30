"""Local crash bundle writer."""

from __future__ import annotations

import json
import os
import platform
import traceback
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from drystone.collect import drystone_version
from drystone.crash.known_values import CrashRedactor, KnownValues
from drystone.crash.metadata import (
    git_commit,
    profiles_from,
    project_identifiers,
    snapshots_from,
)
from drystone.crash.redact import Redactor, fenced_block, neutralize_untrusted, redact_for_sharing
from drystone.crash.types import CrashBundle, RunLogWithIdentity

INCOMPLETE_REDACTION_WARNING = (
    "Incomplete redaction: could not load all private paths or saved project identifiers. "
    "AI and GitHub sharing blocked. Keep this bundle local; do not share it."
)


def crash_directory() -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    root = Path(state_home) if state_home else Path.home() / ".local" / "state"
    return root / "drystone" / "crash"


def last_events(path: Path, *, limit: int = 200) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()[-limit:]
    except OSError:
        return []
    events: list[dict[str, Any]] = []
    for line in lines:
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            events.append(payload)
    return events


def _atomic_private_write(path: Path, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def write_crash_bundle(
    exc: BaseException,
    *,
    runlog: RunLogWithIdentity,
    command: str | None,
    args: list[str],
    bundle_dir: Path | None = None,
) -> CrashBundle:
    known_values, redaction_complete = _collect_known_values(args)
    redactor = CrashRedactor(snapshot_paths=snapshots_from(args), known_values=known_values)
    now = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    target = bundle_dir or crash_directory() / f"{now}-{runlog.run_id}"
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(target, 0o700)
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    payload = {
        "created_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "run_id": runlog.run_id,
        "version": drystone_version(),
        "git_commit": git_commit(),
        "python": platform.python_version(),
        "os": platform.system(),
        "arch": platform.machine(),
        "redaction_complete": redaction_complete,
        "command": _safe_text(command or "", redactor),
        "args": [_safe_text(str(arg), redactor) for arg in args],
        "exception": {
            "type": _safe_text(type(exc).__name__, redactor),
            "message": _safe_text(str(exc), redactor),
            "traceback": _safe_text(tb, redactor),
        },
        "run_log_events": _redact_json(last_events(runlog.path), redactor),
    }
    report = render_report(payload, target, redactor=redactor)
    bundle_text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _atomic_private_write(target / "bundle.json", bundle_text)
    _atomic_private_write(target / "report.md", report)
    return CrashBundle(
        target,
        target / "bundle.json",
        target / "report.md",
        report,
        payload["exception"]["type"],
        _safe_text(_module(exc), redactor),
        redactor,
        redaction_complete=redaction_complete,
    )


def _collect_known_values(args: list[str]) -> tuple[KnownValues, bool]:
    from drystone.project.store import projects_dir

    identifiers, complete = project_identifiers()
    identifiers.extend(("PROFILE", profile) for profile in profiles_from(args))
    known_values = KnownValues()
    for kind, value in identifiers:
        # Preserve the existing placeholder kind for very short project identifiers.
        neutral = _neutralized_text(value)
        if len(neutral) <= 2:
            kind = "PROFILE"
        known_values.add(kind, neutral)
        if neutral != value:
            known_values.add(kind, value)
    for kind, get_path in (("PROJECTS_ROOT", projects_dir), ("HOME", Path.home)):
        try:
            value = str(get_path())
        except Exception:  # noqa: BLE001 - keep the bundle local if a root cannot be located
            complete = False
            continue
        known_values.add(kind, value, path=True)
        neutral = _neutralized_text(value)
        if neutral != value:
            known_values.add(kind, neutral, path=True)
    return known_values, complete


def _neutralized_text(text: str) -> str:
    safe = text.encode("utf-8", "backslashreplace").decode("utf-8")
    return neutralize_untrusted(safe)


def _safe_text(text: str, redactor: Redactor) -> str:
    """Neutralise control characters first, then redact so removed bytes cannot rejoin a secret."""
    return redactor.redact(_neutralized_text(text))


def _redact_json(value: Any, redactor: Redactor) -> Any:
    if isinstance(value, str):
        return _safe_text(value, redactor)
    if isinstance(value, list):
        return [_redact_json(item, redactor) for item in value]
    if isinstance(value, dict):
        return {_safe_text(str(k), redactor): _redact_json(v, redactor) for k, v in value.items()}
    return value


def _module(exc: BaseException) -> str:
    tb = exc.__traceback__
    last = None
    while tb is not None:
        last = tb.tb_frame.f_globals.get("__name__")
        tb = tb.tb_next
    module = str(last or type(exc).__module__)
    return "drystone.cli.main" if module == "builtins" else module


def render_report(
    payload: dict[str, Any], bundle_dir: Path, *, redactor: CrashRedactor | None = None
) -> str:
    exc = payload["exception"]
    events = json.dumps(payload["run_log_events"], indent=2, ensure_ascii=False)
    invocation = f"Command: {payload['command']}\nArgs: {payload['args']}"
    # The local bundle label should not consume path numbers used for crash data and diagnoses.
    bundle_label = _neutralized_text(str(bundle_dir))
    if redactor is not None:
        bundle_label = redactor.redact_known_values(bundle_label)
    bundle_label = redact_for_sharing(bundle_label)
    warning = (
        f"**{INCOMPLETE_REDACTION_WARNING}**\n\n"
        if payload.get("redaction_complete") is False
        else ""
    )
    return (
        "# Crash bundle\n\n"
        f"{warning}"
        f"Bundle: `{bundle_label}`\n\n"
        f"Exception: `{exc['type']}`\n\n"
        f"{fenced_block(exc['message'], 'text')}\n"
        f"Version: `{payload['version']}`  Git: `{payload['git_commit'] or 'unknown'}`\n\n"
        f"{fenced_block(invocation, 'text')}\n"
        "## Traceback\n\n"
        f"{fenced_block(exc['traceback'], 'text')}\n"
        "## Last run-log events\n\n"
        f"{fenced_block(events, 'json')}"
    )
