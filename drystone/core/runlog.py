"""Crash-safe per-run JSONL audit/debug log."""

from __future__ import annotations

import json
import os
import platform
import re
import sys
import time
import traceback as traceback_module
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO
from uuid import uuid4

MAX_RUN_LOGS = 50
_REDACTED = "[REDACTED]"

_AWS_ACCESS_KEY = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")
_AWS_SECRET_ASSIGNMENT = re.compile(
    r"(?i)aws_secret_access_key[ \t]*=[ \t]*(?!\[REDACTED\])[^\s,;]+"
)
_AWS_SESSION_TOKEN_ASSIGNMENT = re.compile(
    r"(?i)(?:aws_session_token|session_token|x-amz-security-token)[ \t]*=[ \t]*"
    r"(?!\[REDACTED\])[^\s,;]+"
)
_AWS_SECRET_KEY = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])")
_BEARER_TOKEN = re.compile(r"(?i)\bbearer\s+[-._~+/A-Za-z0-9=]+")
_AUTHORIZATION_KEY = r"(?:Proxy-Authorization|Authorization)"
_QUOTED_AUTHORIZATION_VALUE = re.compile(
    rf"(?i)((?:b?[\"']{_AUTHORIZATION_KEY}[\"']|{_AUTHORIZATION_KEY})"
    rf"\s*[:=]\s*)(b?)([\"'])(?:\\.|(?!\3).)*(\3)"
)
_BRACKETED_QUOTED_AUTHORIZATION_VALUE = re.compile(
    rf"(?i)((?:b?[\"']{_AUTHORIZATION_KEY}[\"']|{_AUTHORIZATION_KEY})"
    rf"\s*:\s*\[\s*)(b?)([\"'])(?:\\.|(?!\3).)*(\3)"
)
_TUPLE_QUOTED_AUTHORIZATION_VALUE = re.compile(
    rf"(?i)((?:b?[\"']{_AUTHORIZATION_KEY}[\"'])\s*,\s*)(b?)([\"'])(?:\\.|(?!\3).)*(\3)"
)
# An unquoted Authorization value is a scheme word plus one credential run, or just that run.
# The run keeps its own commas and semicolons (Digest, Hawk and AWS4 parameter lists), so the
# first plain whitespace that is not part of such a list ends the credential and keeps the prose
# after it, instead of eating the rest of the line.
_AUTH_SCHEME = r"[A-Za-z][A-Za-z0-9._+-]{0,23}"
_AUTH_PARAM_RUN = r"[^\s,;]+(?:[;,][ \t]*[^\s,;]+)*"
_UNQUOTED_AUTHORIZATION_VALUE = re.compile(
    rf"(?im)\b({_AUTHORIZATION_KEY})([ \t]*[:=][ \t]*)(?!\[REDACTED\])"
    rf"(?:(?:{_AUTH_SCHEME})[ \t]+)?(?:{_AUTH_PARAM_RUN})"
)
_ANTHROPIC_KEY = re.compile(r"\bsk-ant-[A-Za-z0-9_-]+")
_SECRET_FIELD_NAMES = (
    r"SessionToken|session_token|SecurityToken|X-Amz-Security-Token|SecretAccessKey|"
    r"secret_access_key|Password|password|token|Authorization|Proxy-Authorization"
)
_DOUBLE_QUOTED_SECRET_FIELD = re.compile(
    rf'(?i)("(?:{_SECRET_FIELD_NAMES})"\s*:\s*)"(?:\\.|[^"\\])*"'
)
_SINGLE_QUOTED_SECRET_FIELD = re.compile(
    rf"(?i)('(?:{_SECRET_FIELD_NAMES})'\s*:\s*)'(?:\\.|[^'\\])*'"
)
_QUOTED_SECRET_KV = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])({_SECRET_FIELD_NAMES})(\s*[=:]\s*)([\"'])(.*?)(\3)"
)
_UNQUOTED_SECRET_KV = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])({_SECRET_FIELD_NAMES})([ \t]*[=:][ \t]*)"
    rf"(?!\[REDACTED\])([^\s,;}}]+)"
)
_LONG_BASE64_LIKE_TOKEN = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+=]{100,}(?![A-Za-z0-9/+])")
_CURRENT: ContextVar[RunLogProtocol | None] = ContextVar("drystone_runlog", default=None)


def _redact_bare_aws_secret(match: re.Match[str]) -> str:
    candidate = match.group(0)
    if candidate.startswith("/"):
        return candidate
    if not any(char.isdigit() for char in candidate):
        return candidate
    if not any(char.isupper() for char in candidate):
        return candidate
    if not any(char.islower() for char in candidate):
        return candidate
    return _REDACTED


def _redact_unquoted_secret_kv(match: re.Match[str]) -> str:
    field = match.group(1)
    separator = match.group(2)
    value = match.group(3)
    following = match.string[match.end() :]
    if (
        field.casefold() in {"password", "token"}
        and ":" in separator
        and separator[-1:].isspace()
        and re.fullmatch(r"[A-Z][a-z]+", value)
        and re.match(r" [a-z]+\b", following)
    ):
        return match.group(0)
    return f"{field}{separator}{_REDACTED}"


#: ``scheme://user:password@host``: bound scheme probing and split at the first colon.
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,63}://)[^\s/:@]+:[^\s/@]+@")


def _redact_secretish_kv(match: re.Match[str]) -> str:
    field, separator, quote = match.group(1), match.group(2), match.group(3)
    if field.casefold() in {"password", "token"}:
        # Bare password/token keep the prose heuristic of ``_redact_unquoted_secret_kv``.
        return match.group(0)
    return f"{field}{separator}{quote}{_REDACTED}{quote}"


_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r".*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
#: Three base64url segments starting with a JSON header, or a lone JSON-looking segment.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,}){0,2}")


#: Field names that end in a secret-bearing word (DB_PASSWORD, client_secret, access_token).
_SECRETISH_NAME = (
    r"[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)s?"
)
_JSON_SECRETISH_FIELD = re.compile(rf'(?i)("{_SECRETISH_NAME}"\s*:\s*)"(?:\\.|[^"\\])*"')
_KV_SECRETISH_FIELD = re.compile(
    rf"(?i)(?<![A-Za-z0-9])({_SECRETISH_NAME})([ \t]*[=:][ \t]*)([\"']?)"
    rf"(?!\[REDACTED\])[^\s,;}}\"']+\3"
)


def redact_secrets(text: str) -> str:
    """Return ``text`` with known credential/token shapes replaced."""
    redacted = _BRACKETED_QUOTED_AUTHORIZATION_VALUE.sub(r"\1\2\3" + _REDACTED + r"\4", text)
    redacted = _TUPLE_QUOTED_AUTHORIZATION_VALUE.sub(r"\1\2\3" + _REDACTED + r"\4", redacted)
    redacted = _QUOTED_AUTHORIZATION_VALUE.sub(r"\1\2\3" + _REDACTED + r"\4", redacted)
    redacted = _UNQUOTED_AUTHORIZATION_VALUE.sub(r"\1\2" + _REDACTED, redacted)
    redacted = _DOUBLE_QUOTED_SECRET_FIELD.sub(r'\1"' + _REDACTED + '"', redacted)
    redacted = _SINGLE_QUOTED_SECRET_FIELD.sub(r"\1'" + _REDACTED + "'", redacted)
    redacted = _QUOTED_SECRET_KV.sub(r"\1\2\3" + _REDACTED + r"\5", redacted)
    redacted = _UNQUOTED_SECRET_KV.sub(_redact_unquoted_secret_kv, redacted)
    redacted = _AWS_SECRET_ASSIGNMENT.sub("aws_secret_access_key=" + _REDACTED, redacted)
    redacted = _AWS_SESSION_TOKEN_ASSIGNMENT.sub(
        lambda match: match.group(0).split("=", 1)[0] + "=" + _REDACTED, redacted
    )
    redacted = _URL_USERINFO.sub(r"\1" + _REDACTED + "@", redacted)
    redacted = _AWS_ACCESS_KEY.sub(_REDACTED, redacted)
    redacted = _BEARER_TOKEN.sub("Bearer " + _REDACTED, redacted)
    redacted = _ANTHROPIC_KEY.sub(_REDACTED, redacted)
    redacted = _JSON_SECRETISH_FIELD.sub(r'\1"' + _REDACTED + '"', redacted)
    redacted = _KV_SECRETISH_FIELD.sub(_redact_secretish_kv, redacted)
    redacted = _PEM_PRIVATE_KEY.sub(_REDACTED, redacted)
    redacted = _JWT.sub(_REDACTED, redacted)
    redacted = _LONG_BASE64_LIKE_TOKEN.sub(_REDACTED, redacted)
    return _AWS_SECRET_KEY.sub(_redact_bare_aws_secret, redacted)


def log_directory() -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    if state_home:
        return Path(state_home) / "drystone" / "logs"
    return Path.home() / ".local" / "state" / "drystone" / "logs"


def latest_log_file(directory: Path | None = None, *, exclude: Path | None = None) -> Path | None:
    logs_dir = directory or log_directory()
    try:
        candidates = [path for path in logs_dir.glob("*.jsonl") if path != exclude]
        return max(candidates, key=lambda path: path.stat().st_mtime)
    except (OSError, ValueError):
        return None


class RunLogProtocol:
    def event(self, event: str, level: str = "info", **fields: Any) -> None: ...

    def run_start(self, *, version: str, git_commit: str | None = None) -> None: ...

    def aws_call(
        self,
        *,
        service: str,
        region: str,
        action: str,
        status: str,
        error_code: str | None = None,
        duration_ms: int = 0,
        attempt: int | None = None,
    ) -> None: ...

    def collector(self, *, key: str, region: str, status: str, entries: int) -> None: ...

    def exception(self, exc: BaseException) -> None: ...

    def run_end(self, *, exit_code: int, duration_ms: int) -> None: ...


class NoOpRunLog(RunLogProtocol):
    io_errors = 0

    def event(self, event: str, level: str = "info", **fields: Any) -> None:
        return None

    def run_start(self, *, version: str, git_commit: str | None = None) -> None:
        return None

    def aws_call(
        self,
        *,
        service: str,
        region: str,
        action: str,
        status: str,
        error_code: str | None = None,
        duration_ms: int = 0,
        attempt: int | None = None,
    ) -> None:
        return None

    def collector(self, *, key: str, region: str, status: str, entries: int) -> None:
        return None

    def exception(self, exc: BaseException) -> None:
        return None

    def run_end(self, *, exit_code: int, duration_ms: int) -> None:
        return None


_NOOP = NoOpRunLog()


def current_runlog() -> RunLogProtocol:
    return _CURRENT.get() or _NOOP


def _utc_timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _filename_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")


def _sanitize(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize(item) for item in value]
    if isinstance(value, dict):
        return {str(_sanitize(key)): _sanitize(item) for key, item in value.items()}
    return value


class RunLog(RunLogProtocol):
    """Append-only JSONL log for a single Drystone invocation."""

    def __init__(
        self,
        *,
        command: str | None,
        args: list[str] | tuple[str, ...],
        directory: Path | None = None,
    ) -> None:
        self.command = command
        self.args = list(args)
        self.directory = directory or log_directory()
        self.run_id = uuid4().hex
        self.path = self.directory / f"{_filename_timestamp()}-{os.getpid()}.jsonl"
        self.io_errors = 0
        self._file: TextIO | None = None
        self._token: Any = None

    def __enter__(self) -> RunLog:
        try:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.directory, 0o700)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            fd = os.open(self.path, flags, 0o600)
        except OSError:
            self.io_errors += 1
            self._token = _CURRENT.set(self)
            return self
        try:
            os.chmod(self.path, 0o600)
            self._file = os.fdopen(fd, "a", encoding="utf-8", errors="backslashreplace")
        except OSError:
            self.io_errors += 1
            os.close(fd)
            self._token = _CURRENT.set(self)
            return self
        self._rotate()
        self._token = _CURRENT.set(self)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._token is not None:
            _CURRENT.reset(self._token)
            self._token = None
        if self._file is not None:
            try:
                self._file.close()
            except OSError:
                self.io_errors += 1
            self._file = None

    def _rotate(self) -> None:
        try:
            files = sorted(
                self.directory.glob("*.jsonl"),
                key=lambda path: (path.stat().st_mtime, path.name),
                reverse=True,
            )
            for old in files[MAX_RUN_LOGS:]:
                old.unlink()
        except OSError:
            self.io_errors += 1

    def event(self, event: str, level: str = "info", **fields: Any) -> None:
        record = {"ts": _utc_timestamp(), "run_id": self.run_id, "event": event, "level": level}
        record.update({key: _sanitize(value) for key, value in fields.items()})
        self._write(record, fsync=event in {"exception", "run_end"})

    def _write(self, record: dict[str, Any], *, fsync: bool) -> None:
        if self._file is None:
            return
        try:
            self._file.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            self._file.flush()
            if fsync:
                os.fsync(self._file.fileno())
        except (OSError, ValueError, TypeError):
            self.io_errors += 1

    def run_start(self, *, version: str, git_commit: str | None = None) -> None:
        self.event(
            "run_start",
            version=version,
            git_commit=git_commit,
            python=platform.python_version(),
            os=platform.system(),
            arch=platform.machine(),
            command=self.command,
            args=self.args,
        )

    def aws_call(
        self,
        *,
        service: str,
        region: str,
        action: str,
        status: str,
        error_code: str | None = None,
        duration_ms: int = 0,
        attempt: int | None = None,
    ) -> None:
        self.event(
            "aws_call",
            level="error" if status == "error" else "info",
            service=service,
            region=region,
            action=action,
            status=status,
            error_code=error_code,
            duration_ms=duration_ms,
            attempt=attempt,
        )

    def collector(self, *, key: str, region: str, status: str, entries: int) -> None:
        level = "error" if status == "error" else "info"
        self.event("collector", level=level, key=key, region=region, status=status, entries=entries)

    def exception(self, exc: BaseException) -> None:
        self.event(
            "exception",
            level="error",
            type=type(exc).__name__,
            message=str(exc),
            traceback="".join(traceback_module.format_exception(type(exc), exc, exc.__traceback__)),
        )

    def run_end(self, *, exit_code: int, duration_ms: int) -> None:
        self.event(
            "run_end",
            level="error" if exit_code else "info",
            exit_code=exit_code,
            duration_ms=duration_ms,
        )


def monotonic_ms_since(start: float) -> int:
    return max(0, int((time.monotonic() - start) * 1000))


def command_from_args(argv: list[str] | None) -> str | None:
    args = list(sys.argv[1:] if argv is None else argv)
    return next((arg for arg in args if not arg.startswith("-")), None)
