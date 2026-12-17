"""Capture the last auditor turn from a Claude Code Stop payload."""

import json
import os
import re
import stat
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from drystone.ai.safety import CredentialLeakError
from drystone.privacy.account_aliases import resolve_citation_input
from drystone.privacy.gate import PrivacyLeakError

from .context import active_phase_opening
from .privacy import live_citation_token, safe_citation_token, safe_text
from .storage import append_row, open_store, read_rows

TURNS = "turns.jsonl"
_EVIDENCE_TOOLS = {
    "mcp__drystone__phase_facts": "phase facts",
    "mcp__drystone__read_evidence": "evidence",
    "mcp__drystone__project_status": "project status",
}
_PHASE_TOOLS = {"mcp__drystone__phase_start", "mcp__drystone__phase_reopen"}
_EVIDENCE_RESULT = re.compile(
    # An optional engine line (the names notice) may sit between the page header and the block.
    r"(?:Page \d+ of \d+\n(?:(?!<drystone-untrusted)[^\n]*\n)?)?"
    r'<drystone-untrusted nonce="([a-f0-9]{32})" '
    r'source="(phase facts|evidence|project status)">\n'
)
_REGION_TOOL = "mcp__drystone__snapshot_regions_confirm"
_REGION_RECORDED = "Confirmed region scope was recorded and saved."
_LIVE_TOOL = "mcp__drystone__aws_run"
_LIVE_RESULT = re.compile(
    r'<drystone-untrusted nonce="([a-f0-9]{32})" source="AWS command output">\n'
)


def _identifier(value: object) -> str:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
        or safe_text(value) != value
    ):
        raise ValueError("invalid identifier")
    return value


def _metadata_token(value: object) -> str | None:
    # Transcript metadata is a token, not arbitrary prose. This excludes <synthetic>.
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value):
        return None
    try:
        return value if safe_text(value) == value else None
    except (PrivacyLeakError, CredentialLeakError):
        return None


def _model_fallback(row: dict) -> dict[str, str | None] | None:
    original = _metadata_token(row.get("originalModel"))
    fallback = _metadata_token(row.get("fallbackModel"))
    if original is None or fallback is None:
        return None
    # Explicit allowlist: never take the notice text, identifiers or verification state.
    return {
        "original_model": original,
        "fallback_model": fallback,
        "scope": _metadata_token(row.get("scope")),
        "category": _metadata_token(row.get("apiRefusalCategory")),
    }


def _blocks(content: object, kind: str, field: str) -> list[str]:
    if isinstance(content, str) and kind == "text":
        return [content] if content.strip() else []
    if not isinstance(content, list):
        return []
    return [
        block[field]
        for block in content
        if isinstance(block, dict)
        and block.get("type") == kind
        and isinstance(block.get(field), str)
        and block[field].strip()
    ]


def _result_citations(result: dict, tool: str, project: Path | None = None) -> set[str]:
    tokens = set()
    pattern = _LIVE_RESULT if tool == _LIVE_TOOL else _EVIDENCE_RESULT
    for text in _blocks(result.get("content"), "text", "text"):
        if match := pattern.match(text):
            # Only the server-authored footer, never token-like strings inside evidence.
            _, boundary, footer = text.partition(f'\n</drystone-untrusted nonce="{match[1]}">\n')
            if not boundary or (tool != _LIVE_TOOL and match[2] != _EVIDENCE_TOOLS[tool]):
                continue
            lines = (footer,) if tool == _LIVE_TOOL else footer.splitlines()
            for line in lines:
                if tool != _LIVE_TOOL and (
                    safe := safe_citation_token(
                        resolve_citation_input(line, project) if project else line
                    )
                ):
                    tokens.add(safe)
                elif line.startswith("[[file:") and line.endswith("]]"):
                    if live_citation_token(line[7:-2]) == line:
                        tokens.add(line)
    return tokens


def _at_or_after(timestamp: object, opening_time: datetime) -> bool:
    if not isinstance(timestamp, str):
        return False
    try:
        return datetime.fromisoformat(timestamp) >= opening_time
    except (ValueError, TypeError):
        return False


def _latest_turn(
    path: Path, session_id: str, opening_time: datetime | None, project: Path | None = None
) -> dict:
    turn_id = None
    auditor = []
    auditor_attached_image = False
    assistant: list[str] = []
    models: dict[str, None] = {}
    fallback = None
    tools: list[str] = []
    tracked_calls: dict[str, str] = {}
    region_scope_recorded = False
    citations: set[str] = set()
    phase_citations: set[str] = set()
    undated_citations: set[str] = set()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as transcript:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("transcript must be a regular file")
        for line in transcript:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(row, dict) or row.get("isSidechain") or row.get("isMeta"):
                continue
            if row.get("type") == "system" and row.get("subtype") == "model_refusal_fallback":
                fallback = _model_fallback(row) or fallback
                continue
            message = row.get("message")
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if row.get("type") == message.get("role") == "user":
                if isinstance(content, list) and any(
                    isinstance(block, dict) and block.get("type") == "tool_result"
                    for block in content
                ):
                    for block in content:
                        if (
                            isinstance(block, dict)
                            and block.get("type") == "tool_result"
                            and isinstance(block.get("tool_use_id"), str)
                            and block["tool_use_id"] in tracked_calls
                            and not block.get("is_error")
                        ):
                            tool = tracked_calls[block["tool_use_id"]]
                            if tool == _REGION_TOOL:
                                # Only the tool's successful result, not a call or assistant claim.
                                text = _blocks(block.get("content"), "text", "text")
                                if text and text[0].partition("\n")[0] == _REGION_RECORDED:
                                    region_scope_recorded = True
                                continue
                            tokens = _result_citations(block, tool, project)
                            citations.update(tokens)
                            if (
                                tool == _LIVE_TOOL
                                or opening_time is None
                                or _at_or_after(row.get("timestamp"), opening_time)
                            ):
                                phase_citations.update(tokens)
                            elif "timestamp" not in row:
                                undated_citations.update(tokens)
                    continue
                text = _blocks(content, "text", "text")
                has_image = isinstance(content, list) and any(
                    isinstance(block, dict) and block.get("type") == "image" for block in content
                )
                if text or has_image:
                    turn_id, auditor = row.get("uuid"), text
                    auditor_attached_image = has_image
                    assistant.clear()
                    models.clear()
                    fallback = None
                    tools.clear()
                    tracked_calls.clear()
                    region_scope_recorded = False
                    citations.clear()
                    phase_citations.clear()
                    undated_citations.clear()
            elif row.get("type") == message.get("role") == "assistant":
                if isinstance(content, (str, list)) and (
                    model := _metadata_token(message.get("model"))
                ):
                    models[model] = None
                assistant.extend(_blocks(content, "text", "text"))
                tools.extend(_blocks(content, "tool_use", "name"))
                if isinstance(content, list):
                    tracked_calls.update(
                        (block["id"], block["name"])
                        for block in content
                        if isinstance(block, dict)
                        and block.get("type") == "tool_use"
                        and isinstance(block.get("name"), str)
                        and (
                            block["name"] in _EVIDENCE_TOOLS
                            or block["name"] in {_LIVE_TOOL, _REGION_TOOL}
                        )
                        and isinstance(block.get("id"), str)
                    )
    # Older transcripts may not date tool results. In a turn that changes the
    # lifecycle, undated results cannot prove which side of the opening they came from.
    if _PHASE_TOOLS.isdisjoint(tools):
        phase_citations.update(undated_citations)
    return {
        "turn_id": _identifier(turn_id),
        "session_id": session_id,
        "timestamp": datetime.now(UTC).isoformat(),
        "auditor_text": safe_text("\n".join(auditor)),
        "auditor_attached_image": auditor_attached_image,
        "assistant_text": safe_text("\n".join(assistant)),
        "tool_calls": [safe_text(name) for name in tools],
        "citations": sorted(citations),
        **({"answering_models": list(models)} if models else {}),
        **({"model_fallback": fallback} if fallback else {}),
        **({"region_scope_recorded": True} if region_scope_recorded else {}),
        **({"phase_citations": sorted(phase_citations)} if phase_citations != citations else {}),
    }


def record_error(project: Path, stage: str, error: str) -> None:
    """Best-effort diagnostic; callers supply fixed, non-sensitive messages."""
    try:
        with open_store(project, "scribe_errors.jsonl", write=True) as stream:
            assert stream is not None
            append_row(
                stream, {"timestamp": datetime.now(UTC).isoformat(), "stage": stage, "error": error}
            )
    except OSError:
        pass


def stop(project: Path, stdin: TextIO, *, runner: Callable[[Path], None]) -> int:
    """Archive once and hand off to a runner, without writing to the hook's stdio."""
    error = "invalid Stop payload"
    try:
        payload = json.loads(stdin.read(65536))
        if not isinstance(payload, dict) or payload.get("hook_event_name") != "Stop":
            raise ValueError("expected Stop payload")
        session = _identifier(payload.get("session_id"))
        transcript = Path(payload["transcript_path"])
        if not transcript.is_absolute():
            raise ValueError("expected absolute transcript path")
        error = "could not read a safe turn from the transcript"
        opening = active_phase_opening(project)
        turn = _latest_turn(transcript, session, opening.ts if opening else None, project)
        if opening is not None:
            turn["phase_opening_id"] = opening.id
        error = "could not archive the turn"
        with open_store(project, TURNS, write=True) as stream:
            assert stream is not None
            if not any(row["turn_id"] == turn["turn_id"] for row in read_rows(stream)):
                append_row(stream, turn)
        if "model_fallback" in turn:
            # Publish independently of the background extractor's progress or availability.
            from drystone.mcp.ui_state import refresh_ui_state

            refresh_ui_state(project)
        error = "could not start extraction"
        runner(project)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
        PrivacyLeakError,
        CredentialLeakError,
    ):
        record_error(project, "stop", error)
    return 0
