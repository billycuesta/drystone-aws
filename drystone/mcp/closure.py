"""Close phases, prompting the auditor only when something remains untreated."""

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field

from drystone.ai.safety import credential_gate
from drystone.logbook.store import LogbookView, read_logbook
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_reference,
    non_acceptance_message,
    protect_confirmation,
)
from drystone.mcp.i18n import engine_text
from drystone.phases.loader import get_phase, get_phase_title
from drystone.phases.progress import (
    PhaseStatus,
    PhaseSummary,
    ProgressError,
    close_phase,
    phase_status,
    reopen_phase,
    require_phase_prerequisite,
    summarize_phase,
)
from drystone.project.models import ProjectLanguage, resolve_project_language
from drystone.project.store import load_project, project_dir, save_project

_PHASE_CHANGED = "Phase progress changed; request closure again"
_CLOSE_ERROR = "Could not close the phase; check the phase and current coverage"


_Choice = Literal["Cerrar", "No cerrar"]


def _labeled_choices(schema: dict) -> None:
    # The existing consent values are protocol data; only the visible labels change.
    close, keep_open = schema.pop("enum")
    schema["oneOf"] = [
        {"const": close, "title": engine_text("closure.close")},
        {"const": keep_open, "title": engine_text("closure.keep_open")},
    ]


class _Decision(BaseModel):
    decision: _Choice = Field(title=engine_text("closure.decision", "es"))


class _EnglishDecision(_Decision):
    decision: _Choice = Field(
        title=engine_text("closure.decision"), json_schema_extra=_labeled_choices
    )


class _StaleClosure(ValueError):
    """The prepared closure no longer describes the phase."""


@dataclass(frozen=True)
class _Closure:
    directory: Path
    summary: PhaseSummary
    before: LogbookView
    proposals: tuple[str, ...]
    language: ProjectLanguage

    @property
    def gaps(self) -> tuple[tuple[str, tuple[str, ...]], ...]:
        return (
            ("closure.gap.proposals", self.proposals),
            ("closure.gap.required", self.summary.required_open),
            ("closure.gap.optional", self.summary.optional_not_reviewed),
        )

    @property
    def needs_confirmation(self) -> bool:
        return any(ids for _, ids in self.gaps)


def _pending_proposals(directory: Path, phase_id: str, view: LogbookView) -> tuple[str, ...]:
    # The finding module currently registers phase_close as well.
    from drystone.mcp.findings import list_proposed
    from drystone.phases.review import pending_review_relations, proposal_status

    items, _ = proposal_status(view, phase_id)
    return (
        *(row.finding_id for row in list_proposed(directory, phase_id=phase_id, view=view)),
        *(proposal.id for proposal in items.values()),
        *(proposal.id for proposal in pending_review_relations(view, phase_id)),
    )


def register_phase_close(server: MCPServer, slug: str, root: Path) -> None:
    protect_confirmation(server, "phase_close", stale=_PHASE_CHANGED)

    def prepare(ctx: Context, phase_id: str | None) -> _Closure | str:
        try:
            directory = project_dir(slug, base=root)
            project = load_project(slug, base=root)
            selected = phase_id if phase_id is not None else project.active_phase
            if selected is None:
                return (
                    _PHASE_CHANGED
                    if ctx.request_state
                    else "No active phase; specify a phase to close"
                )
            before = read_logbook(directory)
            summary = summarize_phase(selected, before, directory)
            if summary.status is not PhaseStatus.in_progress:
                return (
                    _PHASE_CHANGED
                    if ctx.request_state
                    else f"{summary.phase_id} is not in progress"
                )
            proposals = _pending_proposals(directory, selected, before)
            closure = _Closure(
                directory, summary, before, proposals, resolve_project_language(project.language)
            )
        except (ValueError, OSError):
            return _CLOSE_ERROR
        if ctx.request_state and not closure.needs_confirmation:
            # A retry must not silently switch to the no-confirmation closure path.
            return _PHASE_CHANGED
        return closure

    async def confirmation(
        closure: Annotated[_Closure | str, Resolve(prepare)],
    ) -> Elicit[_Decision] | None:
        if isinstance(closure, str) or not closure.needs_confirmation:
            return None
        phase = get_phase(closure.summary.phase_id)
        language = closure.language
        title = get_phase_title(phase.id, language)
        reference = confirmation_reference(
            "phase_close",
            phase.id,
            repr(closure.before.problems),
            *(entry.model_dump_json() for entry in closure.before.entries),
        )
        proposal_count = len(closure.proposals)
        proposals = engine_text(
            "closure.proposal" if proposal_count == 1 else "closure.proposals",
            language,
            count=proposal_count,
        )
        counts = engine_text(
            "closure.pending",
            language,
            required=len(closure.summary.required_open),
            optional=len(closure.summary.optional_not_reviewed),
            proposals=proposals,
        )
        message = "\n".join(
            [
                engine_text("closure.question", language, number=phase.number, title=title),
                counts,
                *(
                    f"{engine_text(key, language)}: {', '.join(ids)}"
                    for key, ids in closure.gaps
                    if ids
                ),
                f"{engine_text('closure.reference', language)}: {reference}",
            ]
        )
        form: type[_Decision] = _Decision if language == "es" else _EnglishDecision
        return ask_confirmation(message, form)

    def close(
        closure: _Closure,
        phase_id: str | None,
        reply: ElicitationResult[_Decision],
    ) -> str:
        response = accepted_reply(reply)
        if closure.needs_confirmation:
            if response is None:
                return non_acceptance_message(reply, language=closure.language)
            if response.decision == "No cerrar":
                return engine_text("closure.kept_open", closure.language)
        phase = closure.summary.phase_id
        if phase_id is None and load_project(slug, base=root).active_phase != phase:
            return _PHASE_CHANGED

        def guard(view: LogbookView, summary: PhaseSummary) -> None:
            # The logbook snapshot includes proposals and acceptances as well as phase state.
            if view != closure.before or summary != closure.summary:
                raise _StaleClosure

        close_phase(closure.directory, phase, undecided_proposals=closure.proposals, guard=guard)
        if closure.needs_confirmation:
            return f"{phase} closed. Confirmation dialog shown; the auditor chose to close."
        return (
            f"{phase} closed. No confirmation dialog was shown; Drystone closed the phase directly."
        )

    @server.tool(structured_output=False)
    def phase_close(
        closure: Annotated[_Closure | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(confirmation)],
        phase_id: str | None = None,
    ) -> str:
        """Close the requested or active phase; ask the auditor only when there are gaps.

        Results: "Cerrar" closes the phase. "No cerrar" accepts keeping it open: nothing is
        closed. Decline, cancel, expiry, an unanswered dialog and an unauthorized answer each
        return their own message and close nothing.
        """
        if isinstance(closure, str):
            result = closure
        else:
            try:
                result = close(closure, phase_id, reply)
            except _StaleClosure:
                result = _PHASE_CHANGED
            except (ValueError, OSError):
                result = _CLOSE_ERROR
        credential_gate(result)
        return result


def register_phase_reopen(server: MCPServer, slug: str, root: Path) -> None:
    @server.tool(structured_output=False)
    def phase_reopen(phase_id: str) -> str:
        """Reopen a closed phase and make it active, keeping prior closures."""
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
            language = resolve_project_language(project.language)
            reason = engine_text("logbook.phase_reopened", language)
            view = read_logbook(directory)
            if phase_status(phase_id, view) is not PhaseStatus.closed:
                raise ProgressError(f"phase {phase_id} is not closed")
            require_phase_prerequisite(directory, phase_id, view)
            updated = project.model_copy(update={"active_phase": phase_id, "active_item": None})
            changed = updated != project
            # Don't record a reopen if the active selection cannot be saved. If the
            # guarded logbook write fails, restore the previous selection.
            if changed:
                save_project(slug, updated, base=root)
            try:
                entry = reopen_phase(directory, phase_id, reason=reason)
            except (ValueError, OSError):
                if changed:
                    save_project(slug, project, base=root)
                raise
            result = f"{entry.phase_id} reopened"
            if project.active_phase not in (None, phase_id):
                result += ". " + engine_text("phase.active", language, phase=phase_id)
        except ProgressError as exc:
            result = str(exc)
        except (ValueError, OSError):
            result = "Could not reopen the phase; check the phase and its status"
        credential_gate(result)
        return result
