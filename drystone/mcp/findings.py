"""Project findings from the logbook and reserve acceptance for auditor confirmation."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field

from drystone.ai.safety import credential_gate
from drystone.logbook.citations import ArtefactCitation, Citation, check_citation
from drystone.logbook.models import (
    Finding,
    FindingBasis,
    FindingSeverity,
    LogbookError,
    ProposedFinding,
)
from drystone.logbook.store import LogbookView, append, has_collected_evidence, read_logbook
from drystone.mcp.closure import register_phase_close
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_block,
    confirmation_reference,
    confirmation_value,
    decision_form,
    explicitly_authorized,
    non_acceptance_message,
    protect_confirmation,
    unauthorized_message,
)
from drystone.mcp.framework import reference_for_phase
from drystone.mcp.i18n import engine_text, review_refusal
from drystone.mcp.review_focus import focus_for_run, within_focus
from drystone.phases.models import CatalogError
from drystone.phases.progress import ProgressError, record_finding
from drystone.privacy.account_aliases import resolve_citation_input
from drystone.project.models import ProjectLanguage, resolve_project_language
from drystone.project.store import load_project, project_dir

_PROPOSAL_CHANGED = "Proposed finding changed; request acceptance again"
_ACCEPT_ERROR = "Could not accept the finding; check proposal, phase and cited evidence"
_EDIT_CHANGED = "Accepted finding changed; request the edit again"
_EDIT_ERROR = "Could not edit the finding"
_INVALID_CITATION = "citation does not exist or is invalid"
_CITATION_REFUSALS = frozenset({_INVALID_CITATION, "finding requires collected evidence"})
_EXTERNAL_ONLY = "External references alone cannot support an accepted finding"
_RequestedBasis = Literal["evidence", "auditor_declaration", "external_reference"]
_REASON_LIMIT = 500


@dataclass(frozen=True)
class _Acceptance:
    proposal: ProposedFinding
    basis: FindingBasis
    statement: str | None
    language: ProjectLanguage
    citations: tuple[Citation, ...] = ()
    basis_entry_id: str = ""


class _AcceptFinding(BaseModel):
    """Base of the accept dialog; the decision and reference fields are added per dialog."""


@dataclass(frozen=True)
class _Edit:
    before: Finding
    after: Finding
    changes: dict[str, str]
    last_edit_id: str | None
    language: ProjectLanguage


class _ConfirmEdit(BaseModel):
    """Only the form's accept action authorizes the edit."""


def propose_finding(
    project_dir: Path,
    *,
    phase_id: str,
    item_id: str,
    title: str,
    description: str,
    severity: FindingSeverity,
    citations: Iterable[Citation | Mapping[str, str]] = (),
    source_turn_id: str = "",
    depends_on: Iterable[str] = (),
) -> str:
    """Append a proposed finding and return its project-local H-id."""
    citations = tuple(resolve_citation_input(c, project_dir) for c in citations)
    entry = append(
        project_dir,
        {
            "type": "proposed_finding",
            "phase_id": phase_id,
            "item_id": item_id,
            "title": title,
            "description": description,
            "severity": severity,
            "citations": tuple(citations),
            "source_turn_id": source_turn_id,
            "depends_on": tuple(depends_on),
        },
    )
    assert isinstance(entry, ProposedFinding)
    return entry.finding_id


def list_proposed(
    project_dir: Path, phase_id: str | None = None, *, view: LogbookView | None = None
) -> tuple[ProposedFinding, ...]:
    """Read undecided proposals in insertion order, optionally from an existing logbook view."""
    logbook = view if view is not None else read_logbook(project_dir)
    return tuple(
        state.proposal
        for state in logbook.findings().values()
        if state.undecided and (phase_id is None or state.proposal.phase_id == phase_id)
    )


def _focus_refusal(directory: Path, acceptance: _Acceptance) -> str | None:
    """Automatic-review findings are re-checked against the run's focus before recording."""
    proposal = acceptance.proposal
    if proposal.source_turn_id != "automatic_phase_review" or acceptance.basis != "evidence":
        return None
    try:
        focus = focus_for_run(
            read_logbook(directory),
            proposal.phase_id,
            reference_for_phase(directory, proposal.phase_id),
        )
        if within_focus(directory, focus, tuple(acceptance.citations)):
            return None
        raise ValueError("outside the review focus")
    except ValueError as exc:
        return review_refusal(exc, acceptance.language)


def _record_accepted(directory: Path, acceptance: _Acceptance, reason: str | None = None) -> str:
    proposal = acceptance.proposal
    record_finding(
        directory,
        proposal.phase_id,
        proposal.item_id,
        {
            "finding_id": proposal.finding_id,
            "title": proposal.title,
            "description": proposal.description,
            "severity": proposal.severity,
            "basis": acceptance.basis,
            "statement": acceptance.statement,
            "citations": acceptance.citations,
            "depends_on": proposal.depends_on,
            # Acceptance is not independent verification of the observation.
            "verification": "potential",
            "confirmation_query": (
                "Verify the observation against the cited evidence."
                if acceptance.basis == "evidence"
                else "Corroborate the auditor's declaration with account evidence."
            ),
            "affected_resources": (),
            "rationale": "",
            "reproduction_steps": (),
            "recommendation": "",
            "status": "open",
            "severity_change_condition": "",
            "reason": reason,
        },
        origin="agent_proposed",
        expected_proposal=proposal,
    )
    return f"{proposal.finding_id} accepted"


def _acceptance_reference(acceptance: _Acceptance) -> str:
    return confirmation_reference(
        "finding_accept",
        acceptance.proposal.model_dump_json(),
        acceptance.basis,
        acceptance.statement or "",
        acceptance.basis_entry_id,
    )


def _decision_reason(approval: _AcceptFinding, safe_field: Callable[[str], str]) -> str | None:
    """Mask and bound the optional auditor reason; a blank reason is stored as absent."""
    text = approval.reason.strip()
    if not text:
        return None
    return safe_field(text)[:_REASON_LIMIT]


def register_confirmation_tools(
    server: MCPServer, slug: str, root: Path, *, safe_field: Callable[[str], str]
) -> None:
    protect_confirmation(server, "finding_accept", stale=_PROPOSAL_CHANGED)

    def prepare(
        finding_id: str, basis: _RequestedBasis, statement: str | None, ctx: Context
    ) -> _Acceptance | str:
        try:
            directory = project_dir(slug, base=root)
            state = read_logbook(directory).findings().get(finding_id)
            project = load_project(slug, base=root)
        except (ValueError, OSError):
            return _ACCEPT_ERROR
        if state is None:
            return _PROPOSAL_CHANGED if ctx.request_state else "Unknown proposed finding identifier"
        if state.accepted is not None:
            return f"{finding_id} already accepted"
        if state.discard is not None:
            return f"{finding_id} is discarded"
        proposal = state.proposal
        if basis == "external_reference":
            return _EXTERNAL_ONLY
        language = resolve_project_language(project.language)
        if basis == "auditor_declaration":
            if not (statement or "").strip():
                return "Auditor declaration requires a statement"
            return _Acceptance(proposal, basis, statement.strip(), language)
        if statement is not None:
            return "Statement requires an auditor declaration basis"
        # On a stateless resume the logbook rechecks citations at the actual write,
        # just as it does after legacy elicitation.
        citation_entry = state.citation_entry
        if not ctx.request_state:
            checks = tuple((c, check_citation(directory, c)) for c in citation_entry.citations)
            if not has_collected_evidence(checks):
                if any(
                    isinstance(citation, ArtefactCitation)
                    and citation.path.startswith("references/")
                    for citation, _ in checks
                ):
                    return _EXTERNAL_ONLY
                return (
                    f"{proposal.finding_id} has no cited collected evidence; "
                    "it must be proposed again with citations"
                )
            if any(not check.exists for _, check in checks):
                return _INVALID_CITATION
        return _Acceptance(
            proposal, basis, None, language, citation_entry.citations, citation_entry.id
        )

    async def confirmation(
        acceptance: Annotated[_Acceptance | str, Resolve(prepare)],
    ) -> Elicit[_AcceptFinding] | None:
        if isinstance(acceptance, str):
            return None
        proposal = acceptance.proposal
        reference = _acceptance_reference(acceptance)
        language = acceptance.language
        title = confirmation_block(
            engine_text("finding.field.title", language),
            safe_field(proposal.title),
            reference=reference,
            language=language,
        )
        question = engine_text(
            "finding.accept",
            language,
            finding_id=proposal.finding_id,
            severity=engine_text(f"severity.{proposal.severity}", language),
        )
        message = f"{question}\n{title}"
        if acceptance.statement is not None:
            declaration = confirmation_value(safe_field(acceptance.statement))
            message += f"\n{engine_text('finding.declaration', language)}: {declaration}"
        reason = Field(default="", title=engine_text("finding.reason", language))
        form = decision_form(
            "AcceptFinding",
            _AcceptFinding,
            language,
            expected_reference=reference,
            reason=(str, reason),
        )
        return ask_confirmation(message, form)

    @server.tool(structured_output=False)
    def finding_accept(
        finding_id: str,
        acceptance: Annotated[_Acceptance | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_AcceptFinding], Resolve(confirmation)],
        basis: _RequestedBasis = "evidence",
        statement: str | None = None,
    ) -> str:
        """Ask the auditor to accept an H-id on cited evidence or their explicit statement."""
        approval = accepted_reply(reply)
        if isinstance(acceptance, str):
            result = acceptance
        elif not explicitly_authorized(approval, _acceptance_reference(acceptance)):
            result = non_acceptance_message(reply) if approval is None else unauthorized_message()
        elif (refusal := _focus_refusal(project_dir(slug, base=root), acceptance)) is not None:
            result = refusal
        else:
            try:
                result = _record_accepted(
                    project_dir(slug, base=root),
                    acceptance,
                    _decision_reason(approval, safe_field),
                )
            except ProgressError as exc:
                result = safe_field(str(exc))
            except CatalogError:
                result = "The finding's phase is unknown or unavailable"
            except LogbookError as exc:
                # Other logbook errors can include file paths or validation dumps.
                reason = str(exc)
                result = reason if reason in _CITATION_REFUSALS else _ACCEPT_ERROR
            except (ValueError, OSError):
                result = _ACCEPT_ERROR
        credential_gate(result)
        return result

    register_phase_close(server, slug, root)


def register_finding_edit(
    server: MCPServer, slug: str, root: Path, *, safe_field: Callable[[str], str]
) -> None:
    protect_confirmation(server, "finding_edit", stale=_EDIT_CHANGED)

    def prepare(
        finding_id: str,
        severity: FindingSeverity | None = None,
        title: str | None = None,
        description: str | None = None,
    ) -> _Edit | str:
        try:
            state = read_logbook(project_dir(slug, base=root)).findings().get(finding_id)
            project = load_project(slug, base=root)
        except (ValueError, OSError):
            return _EDIT_ERROR
        if state is None or state.accepted is None:
            return "Only an accepted finding can be edited"
        if title is not None and not title.strip():
            return "Finding title cannot be blank"
        if any(len(value) > 1024 for value in (title, description) if value is not None):
            return "Keep each edited field at 1024 characters or fewer for confirmation"
        before = state.accepted
        changes = {
            key: value
            for key, value in (
                ("severity", severity),
                ("title", title),
                ("description", description),
            )
            if value is not None and value != getattr(before, key)
        }
        if not changes:
            return "No finding changes requested"
        return _Edit(
            before,
            before.model_copy(update=changes),
            changes,
            state.last_edit.id if state.last_edit is not None else None,
            resolve_project_language(project.language),
        )

    def render_value(finding: Finding, field: str, language: ProjectLanguage) -> str:
        if field == "severity":
            return engine_text(f"severity.{finding.severity}", language)
        return confirmation_value(safe_field(getattr(finding, field)))

    async def confirmation(
        edit: Annotated[_Edit | str, Resolve(prepare)],
    ) -> Elicit[_ConfirmEdit] | None:
        if isinstance(edit, str):
            return None
        reference = confirmation_reference(
            "finding_edit",
            edit.before.model_dump_json(),
            edit.after.model_dump_json(),
            edit.last_edit_id or "",
        )
        language = edit.language
        changes = []
        for field in ("severity", "title", "description"):
            if field in edit.changes:
                label = engine_text(f"finding.field.{field}", language)
                before = render_value(edit.before, field, language)
                after = render_value(edit.after, field, language)
                changes.append(f"{label}: {before} → {after}")
        message = "\n".join(
            [
                engine_text("finding.edit", language, finding_id=edit.before.finding_id),
                *changes,
                f"{engine_text('reference', language)}: {reference}",
            ]
        )
        return ask_confirmation(message, _ConfirmEdit)

    @server.tool(structured_output=False)
    def finding_edit(
        finding_id: str,
        edit: Annotated[_Edit | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_ConfirmEdit], Resolve(confirmation)],
        severity: FindingSeverity | None = None,
        title: str | None = None,
        description: str | None = None,
    ) -> str:
        """Ask the auditor to confirm changes to an accepted finding's severity or text."""
        approval = accepted_reply(reply)
        if isinstance(edit, str):
            return edit
        if approval is None:
            return non_acceptance_message(reply)

        def unchanged(view: LogbookView) -> None:
            current = view.findings().get(finding_id)
            if (
                current is None
                or current.accepted != edit.before
                or (
                    (current.last_edit.id if current.last_edit is not None else None)
                    != edit.last_edit_id
                )
            ):
                raise LogbookError(_EDIT_CHANGED)

        try:
            append(
                project_dir(slug, base=root),
                {
                    "type": "finding_edited",
                    "finding_id": finding_id,
                    **edit.changes,
                },
                guard=unchanged,
            )
        except (ValueError, OSError) as exc:
            return _EDIT_CHANGED if str(exc) == _EDIT_CHANGED else _EDIT_ERROR
        result = f"{finding_id} edited"
        credential_gate(result)
        return result
