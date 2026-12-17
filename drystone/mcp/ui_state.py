"""Build the bounded, display-only state file consumed by the presentation mod."""

import asyncio
import json
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path

from mcp.server.context import CallNext, HandlerResult, ServerMiddleware, ServerRequestContext

from drystone.ai.safety import CredentialLeakError, credential_gate
from drystone.cli.project_snapshot import _latest_full
from drystone.core.evidence import CollectionStatus, SnapshotManifest
from drystone.core.files import atomic_write_text
from drystone.logbook.store import FindingState, LogbookView, read_logbook
from drystone.mcp.framework import reference_for_phase
from drystone.mcp.reading import (
    _live_citation_tokens,
    _point_live_citations,
    _refusal_text,
    _safe_text,
)
from drystone.mcp.scribe.archive import TURNS
from drystone.mcp.scribe.refusals import STATE, unresolved_item_refusals
from drystone.mcp.scribe.storage import open_store, read_rows
from drystone.phases.loader import get_item_title, get_phase, get_phase_title, list_phases
from drystone.phases.models import CatalogError
from drystone.phases.progress import (
    PhaseStatus,
    PointState,
    phase_prerequisite_met,
    phases_with_later_evidence,
    summarize_phase,
)
from drystone.phases.review import review_counts
from drystone.privacy.gate import PrivacyLeakError
from drystone.project.models import ProjectLanguage, ProjectModel, resolve_project_language
from drystone.project.snapshots import current_snapshot
from drystone.project.store import load_project

_TEXT_LIMIT = 120
_ITEM_LIMIT = 30
_FINDING_LIMIT = 20
_CLIENT_QUESTION_LIMIT = 20
_LINE_LIMIT = 5


def _snapshot(project_dir: Path, logbook: LogbookView) -> dict | None:
    full = _latest_full(logbook)
    if full is None:
        return None
    try:
        manifest_path = project_dir / "snapshots" / full.snapshot / "manifest.json"
        manifest = SnapshotManifest.model_validate_json(manifest_path.read_bytes())
        view = current_snapshot(project_dir)
    except (OSError, ValueError):
        return None
    if view is None:
        return None
    return {
        "name": full.snapshot,
        "date": manifest.started_at.date().isoformat(),
        "gaps": sum(entry.status is not CollectionStatus.collected for entry, _ in view.values()),
    }


def _item_state(state: PointState, *, active: bool) -> str:
    if state in {PointState.reviewed, PointState.finding}:
        return "addressed"
    if state is PointState.pending and active:
        return "in_progress"
    return state.value


def _phase(
    project_dir: Path, project: ProjectModel, logbook: LogbookView, *, language: ProjectLanguage
) -> dict | None:
    if project.active_phase is None:
        return None
    try:
        phase = get_phase(project.active_phase)
    except CatalogError:
        return None
    summary = summarize_phase(phase.id, logbook, project_dir, phases=(phase,))
    sources = _point_live_citations(logbook, summary)
    last = summary.last_closure
    refusals = list(unresolved_item_refusals(project_dir, phase, logbook).values())[:_ITEM_LIMIT]
    return {
        **({"item_refusals": [_refusal_text(line) for line in refusals]} if refusals else {}),
        "id": phase.id,
        "title": get_phase_title(phase.id, language),
        "status": summary.status.value,
        "later_evidence": summary.later_evidence,
        "last_closure": (
            {"declared_limitations": list(last.declared_limitations[:_ITEM_LIMIT])}
            if last is not None
            else None
        ),
        "resolved": summary.resolved_required,
        "total": summary.total_required,
        "items": [
            {
                "id": item.id,
                "title": get_item_title(item.id, language),
                "required": item.required,
                "state": _item_state(
                    result.state,
                    active=summary.status is not PhaseStatus.closed
                    and item.id == project.active_item,
                ),
                **({"basis": result.basis} if result.basis is not None else {}),
                **({"live_citations": list(sources[item.id])} if item.id in sources else {}),
            }
            for item, result in zip(
                phase.items[:_ITEM_LIMIT], summary.items[:_ITEM_LIMIT], strict=True
            )
        ],
    }


def _phases(
    project_dir: Path, project: ProjectModel, logbook: LogbookView, *, language: ProjectLanguage
) -> list[dict]:
    """Project the whole catalog without changing the active-phase contract."""
    result = []
    for info in list_phases():
        if not info.available:
            result.append(
                {
                    "id": info.id,
                    "number": info.number,
                    "title": info.title,
                    "status": "not_started",
                    "prerequisite_met": phase_prerequisite_met(project_dir, info.id, logbook),
                    "review_available": False,
                    "review_progress": {"reviewed": 0, "total": 0},
                    "pending_proposals": 0,
                    "resolved": 0,
                    "total": 0,
                    "later_evidence": False,
                    "items": [],
                }
            )
            continue
        phase = get_phase(info.id)
        summary = summarize_phase(info.id, logbook, project_dir)
        reviewed, total, pending_proposals = review_counts(logbook, project_dir, info.id)
        reference = reference_for_phase(project_dir, info.id)
        result.append(
            {
                **(
                    {
                        "framework_reference": {
                            "framework": _safe_text(reference[0]["framework"])[:_TEXT_LIMIT],
                            "version": _safe_text(reference[0]["version"])[:_TEXT_LIMIT],
                        }
                    }
                    if reference is not None
                    else {}
                ),
                "review_available": phase_prerequisite_met(project_dir, info.id, logbook)
                and summary.status is not PhaseStatus.closed,
                "review_progress": {"reviewed": reviewed, "total": total},
                "pending_proposals": pending_proposals,
                "id": info.id,
                "number": info.number,
                "title": get_phase_title(info.id, language),
                "status": summary.status.value,
                "prerequisite_met": phase_prerequisite_met(project_dir, info.id, logbook),
                "resolved": summary.resolved_required,
                "total": summary.total_required,
                "later_evidence": summary.later_evidence,
                "items": [
                    {
                        "id": item.id,
                        "title": get_item_title(item.id, language),
                        "required": item.required,
                        "state": _item_state(
                            state.state,
                            active=summary.status is not PhaseStatus.closed
                            and info.id == project.active_phase
                            and item.id == project.active_item,
                        ),
                    }
                    for item, state in zip(phase.items, summary.items, strict=True)
                ],
            }
        )
    return result


def _scribe_notices(project_dir: Path) -> tuple[dict, int, list[str], dict]:
    from drystone.mcp.scribe.extract import annotation_notice

    # Read the scribe's persisted notices in archive order, as in
    # last_annotated_summaries, retaining the turn ID so the mod can deduplicate.
    order = []
    fallback_by_session = {}
    latest_session = None
    with open_store(project_dir, TURNS) as stream:
        for row in read_rows(stream):
            order.append(row["turn_id"])
            latest_session = row.get("session_id")
            if latest_session and (fallback := row.get("model_fallback")):
                fallback_by_session[latest_session] = fallback
    model_notice = (
        {
            "model_fallback": fallback_by_session[latest_session],
            "model_fallback_session_id": latest_session,
        }
        if latest_session in fallback_by_session
        else {}
    )
    annotated: dict[str, dict] = {}
    pending: set[str] = set()
    with open_store(project_dir, STATE) as stream:
        for row in read_rows(stream):
            if row["status"] == "annotated":
                annotated[row["turn_id"]] = row
            elif row["status"] == "pending":
                pending.add(row["turn_id"])
    pending_count = len(pending.intersection(order).difference(annotated))
    for turn_id in reversed(order):
        if turn_id in annotated:
            row = annotated[turn_id]
            saved, rejected = annotation_notice(row)
            item_refusals = {item["notice"] for item in row.get("item_refusals", ())}
            visible = rejected[:_LINE_LIMIT]
            item_lines = {line: _refusal_text(line) for line in visible if line in item_refusals}
            return (
                {
                    "turn_id": turn_id,
                    "lines": saved[:_LINE_LIMIT],
                    "rejections": [item_lines.get(line, line) for line in visible],
                },
                pending_count,
                list(item_lines.values()),
                model_notice,
            )
    return {"turn_id": "", "lines": [], "rejections": []}, pending_count, [], model_notice


def _mask_fields(value, account_id: str):
    if isinstance(value, dict):
        return {key: _mask_fields(field, account_id) for key, field in value.items()}
    if isinstance(value, list):
        return [_mask_fields(field, account_id) for field in value]
    if isinstance(value, str):
        try:
            masked = _safe_text(value, account_id=account_id)
            display = " ".join(masked.split())[:_TEXT_LIMIT]
            credential_gate(display)
            return display
        except (CredentialLeakError, PrivacyLeakError):
            return "[redacted]"
    return value


def _finding_row(state: FindingState) -> dict:
    finding = state.accepted or state.proposal
    row = {"id": finding.finding_id, "title": finding.title, "severity": finding.severity}
    citation_entry = state.citation_entry
    if tokens := _live_citation_tokens(citation_entry.citations):
        row["live_citations"] = list(tokens)
    if state.accepted is not None:
        row["basis"] = getattr(citation_entry, "basis", state.accepted.basis)
    if state.last_edit is not None:
        row["edited"] = True
    if state.discard is not None:
        row["reason"] = state.discard.reason
    return row


def build_ui_state(project_dir: Path) -> dict:
    """Project saved state into the presentation mod's versioned JSON schema."""
    project = load_project(project_dir.name, base=project_dir.parent)
    language = resolve_project_language(project.language)
    logbook = read_logbook(project_dir)
    findings = logbook.findings().values()
    proposed = [state for state in findings if state.undecided]
    accepted = [state for state in findings if state.accepted is not None]
    discarded = [state for state in findings if state.discard is not None]
    marked = [state for state in findings if state.needs_revalidation]
    questions = [state.request for state in logbook.client_questions().values() if state.is_open]
    annotations, pending_count, item_lines, model_notice = _scribe_notices(project_dir)
    return _mask_fields(
        {
            "version": 1,
            "updated_at": datetime.now(UTC).isoformat(),
            "project": {
                "name": project.name,
                "account_id": project.account_id,
                "profile": project.profile or "",
                "language": language,
            },
            "snapshot": _snapshot(project_dir, logbook),
            "phase": _phase(project_dir, project, logbook, language=language),
            "phases": _phases(project_dir, project, logbook, language=language),
            "phases_with_later_evidence": list(phases_with_later_evidence(project_dir, logbook)),
            "proposed_findings": [_finding_row(state) for state in proposed[:_FINDING_LIMIT]],
            "accepted_findings": [_finding_row(state) for state in accepted[:_FINDING_LIMIT]],
            "discarded_findings": [_finding_row(state) for state in discarded[:_FINDING_LIMIT]],
            "findings_to_revalidate": [_finding_row(state) for state in marked[:_FINDING_LIMIT]],
            "findings_to_revalidate_count": len(marked),
            "open_client_questions": [
                {"id": row.id, "question": row.question, "unblocks": row.unblocks}
                for row in questions[:_CLIENT_QUESTION_LIMIT]
            ],
            "open_client_question_count": len(questions),
            "last_annotations": annotations,
            **({"last_item_refusals": item_lines} if item_lines else {}),
            **model_notice,
            "pending_turn_count": pending_count,
        },
        project.account_id,
    )


def _write_state(project_dir: Path, state: dict) -> None:
    directory = project_dir / "mcp"
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink():
        raise OSError("refusing symlink MCP directory")
    atomic_write_text(directory / "ui_state.json", json.dumps(state) + "\n", mode=0o600)


def write_ui_state(project_dir: Path) -> None:
    """Atomically replace the project's private presentation file."""
    _write_state(project_dir, build_ui_state(project_dir))


def _partial_state(project_dir: Path) -> dict:
    """Name only the project's active phase, marked partial, when the full build fails."""
    project = load_project(project_dir.name, base=project_dir.parent)
    language = resolve_project_language(project.language)
    phase = None
    if project.active_phase is not None:
        # Keep the active id even when the catalog cannot title it: never show another phase.
        title = project.active_phase
        with suppress(CatalogError):
            title = get_phase_title(project.active_phase, language)
        phase = {
            "id": project.active_phase,
            "title": title,
            "resolved": 0,
            "total": 0,
            "items": [],
        }
    return _mask_fields(
        {
            "version": 1,
            "updated_at": datetime.now(UTC).isoformat(),
            "project": {
                "name": project.name,
                "account_id": project.account_id,
                "profile": project.profile or "",
                "language": language,
            },
            "snapshot": None,
            "phase": phase,
            "state_partial": True,
            "pending_turn_count": 0,
        },
        project.account_id,
    )


def refresh_ui_state(project_dir: Path) -> None:
    # Presentation is optional; a failed refresh cannot invalidate committed work.
    try:
        write_ui_state(project_dir)
    except Exception:
        # Never leave an older phase on screen: fall back to the active phase, marked partial.
        with suppress(Exception):
            _write_state(project_dir, _partial_state(project_dir))
            return
        # Without the project no phase can be named, so drop the stale file instead.
        directory = project_dir / "mcp"
        if not directory.is_symlink():
            with suppress(OSError):
                (directory / "ui_state.json").unlink(missing_ok=True)


def refresh_after_tool_call(project_dir: Path) -> ServerMiddleware:
    async def middleware(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        result = await call_next(ctx)
        # MCP 2.3 serializes the tool result before returning it to middleware.
        # Refresh after error results too: a failed call must not leave a stale phase on screen.
        if (
            ctx.method == "tools/call"
            and isinstance(result, dict)
            and result.get("resultType", "complete") == "complete"
        ):
            await asyncio.to_thread(refresh_ui_state, project_dir)
        return result

    return middleware
