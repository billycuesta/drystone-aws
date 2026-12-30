"""Crash flow data types."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from drystone.crash.known_values import CrashRedactor


class RunLogWithIdentity(Protocol):
    run_id: str
    path: Path

    def event(self, event: str, level: str = "info", **fields: Any) -> None: ...

    def exception(self, exc: BaseException) -> None: ...


@dataclass(frozen=True)
class CrashBundle:
    bundle_dir: Path
    bundle_path: Path
    report_path: Path
    report_text: str
    shared_report_path: Path
    issue_title: str
    # The redactor that produced this bundle, so a later placeholder in the same incident keeps
    # the numbering the report already established.
    redactor: CrashRedactor
    redaction_complete: bool


@dataclass(frozen=True)
class CrashContext:
    exception: BaseException
    runlog: RunLogWithIdentity
    command: str | None
    args: list[str]
    bundle_dir: Path | None = None


@dataclass(frozen=True)
class CrashFlowResult:
    bundle_dir: Path
    report_path: Path
    issue_opened: bool = False
    ai_used: bool = False
