"""Automatic phase review from saved sources; proposals await auditor decisions."""

import re
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field

from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.models import ItemBasis, ItemProposed, SnapshotCollected
from drystone.logbook.store import LogbookView, append, has_item_evidence, read_logbook
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_reference,
    confirmation_value,
    non_acceptance_message,
    protect_confirmation,
)
from drystone.mcp.framework import NOT_OFFERED, reference_for_phase
from drystone.mcp.i18n import engine_text, review_refusal
from drystone.mcp.reading import _wrapped, recorded_region_scope
from drystone.mcp.review_focus import (
    focus_for_run,
    has_focus,
    item_in_focus,
    item_proposal_in_focus,
    pending_in_focus,
    require_open_run,
    review_run_completed,
    within_focus,
)
from drystone.phases.loader import get_phase
from drystone.phases.progress import (
    PhaseStatus,
    PointState,
    phase_status,
    record_resolution,
    require_phase_prerequisite,
    start_phase,
    summarize_phase,
)
from drystone.phases.review import (
    current_review_run,
    proposal_status,
)
from drystone.privacy.account_aliases import resolve_citation_input
from drystone.privacy.gate import model_gate
from drystone.project.models import resolve_project_language
from drystone.project.snapshots import _current_full_entry
from drystone.project.store import load_project, project_dir


class _Decision(BaseModel):
    decision: Literal["Confirm", "Cancel"] = Field(title="Auditor decision / Decisión del auditor")


def current_full_snapshot(view: LogbookView) -> str | None:
    """Name of the snapshot the review reads: the newest full capture in the logbook."""
    entry = _current_full_entry(view)
    return None if entry is None else entry.snapshot


def current_snapshot_names(view: LogbookView) -> frozenset[str]:
    """Captures a review may cite as current: the newest full capture and its direct complements."""
    full = current_full_snapshot(view)
    if full is None:
        return frozenset()
    complements = (
        entry.snapshot
        for entry in view.entries
        if isinstance(entry, SnapshotCollected)
        and entry.kind == "complement"
        and entry.parent == full
    )
    return frozenset((full, *complements))


def stale_citations(view: LogbookView, citations, language: str) -> str | None:
    """Return a notice when citations name a capture outside the current full snapshot's set."""
    current = current_full_snapshot(view)
    allowed = current_snapshot_names(view)
    stale = sorted(
        {citation.snapshot for citation in citations if citation.snapshot not in allowed}
    )
    if current is None or not stale:
        return None
    return engine_text(
        "review.citation_not_current", language, snapshots=", ".join(stale), current=current
    )


def register_phase_review(
    server: MCPServer, slug: str, root: Path, framework_workflow: tuple
) -> None:
    def decision_language() -> str:
        return resolve_project_language(load_project(slug, base=root).language)

    for tool in ("review_item_accept", "review_item_reject"):
        protect_confirmation(
            server,
            tool,
            stale=lambda: engine_text("review.item.stale", decision_language()),
            language=decision_language,
        )
    # The reference dialog is asked from here; a client that cannot show it gets an explanation.
    protect_confirmation(
        server,
        "automatic_phase_review",
        unavailable=lambda: engine_text("framework.confirmation_unavailable", decision_language()),
        chained=True,
    )

    def context():
        directory = project_dir(slug, base=root)
        project = load_project(slug, base=root)
        return directory, resolve_project_language(project.language)

    choose_reference, prepare_reference, mismatch_reference, load_reference = framework_workflow

    def completed(view: LogbookView, directory: Path, phase_id: str) -> bool:
        return review_run_completed(
            view, directory, phase_id, reference_for_phase(directory, phase_id)
        )

    async def review_choose(phase_id: str) -> Elicit | None:
        directory, _ = context()
        project = load_project(slug, base=root)
        if project.framework.strip().casefold() == "none":
            return None
        try:
            view = read_logbook(directory)
            require_phase_prerequisite(directory, phase_id, view)
            if phase_status(phase_id, view) is PhaseStatus.closed or not completed(
                view, directory, phase_id
            ):
                return None
        except (ValueError, OSError):
            return None
        return await choose_reference(phase_id)

    def review_prepare(
        phase_id: str, selection: Annotated[ElicitationResult, Resolve(review_choose)]
    ) -> object:
        directory, _ = context()
        view = read_logbook(directory)
        if not completed(view, directory, phase_id):
            return "resume"
        if load_project(slug, base=root).framework.strip().casefold() == "none":
            return None  # no framework: no dialog by design, not an auditor choice
        return prepare_reference(phase_id, selection)

    async def review_mismatch(
        phase_id: str,
        prepared: Annotated[object, Resolve(review_prepare)],
    ) -> Elicit | None:
        return await mismatch_reference(phase_id, prepared)

    @server.tool(structured_output=False)
    def automatic_phase_review(
        phase_id: str,
        selection: Annotated[ElicitationResult, Resolve(review_choose)],
        prepared: Annotated[object, Resolve(review_prepare)],
        confirmation: Annotated[ElicitationResult, Resolve(review_mismatch)],
    ) -> str:
        """Start/resume from saved evidence; offer the ticket 01 reference dialog first."""
        directory, language = context()
        try:
            get_phase(phase_id)
            if getattr(selection, "action", "accept") != "accept":
                # Cancelling the reference dialog must not start the review; "without" does.
                return engine_text("review.reference_not_started", language)
            view = read_logbook(directory)
            require_phase_prerequisite(directory, phase_id, view)
            if phase_status(phase_id, view) is PhaseStatus.closed:
                return engine_text("review.closed", language)
            if prepared == NOT_OFFERED:
                # Refuse before any run is opened: a skipped dialog is not a choice.
                return engine_text("framework.not_offered", language)
            no_framework = load_project(slug, base=root).framework.strip().casefold() == "none"
            if prepared == "resume":
                notice = engine_text("framework.open_run_refused", language)
            elif prepared is None and no_framework:
                # No framework: say why no dialog was offered and which command sets one.
                notice = engine_text("framework.no_framework", language, slug=slug)
            else:
                notice = load_reference(phase_id, selection, prepared, confirmation)
            selected = (
                prepared == "resume"
                and current_review_run(view, phase_id) is not None
                and current_review_run(view, phase_id).source_hash is not None
            ) or (
                prepared is not None
                and prepared != "resume"
                and not isinstance(prepared, Exception)
                and notice.split("\n", 1)[0]
                in {
                    engine_text("framework.loaded", language),
                    engine_text("framework.reused", language),
                }
            )
            reference = reference_for_phase(directory, phase_id) if selected else None
            if phase_status(phase_id, view) is PhaseStatus.not_started:
                start_phase(directory, phase_id)
                view = read_logbook(directory)
            run = current_review_run(view, phase_id)
            if (
                run is None
                or run.source_hash != (reference[1] if reference else None)
                or completed(view, directory, phase_id)
            ):
                data, digest = reference if reference is not None else (None, None)
                run = append(
                    directory,
                    {
                        "type": "review_run_started",
                        "phase_id": phase_id,
                        "source_hash": digest,
                        "framework": data["framework"] if data else None,
                        "version": data["version"] if data else None,
                        "focused": data is not None and has_focus(data),
                        "items_only_complete_at_start": data is None
                        and not pending_in_focus(
                            view, directory, phase_id, reference_for_phase(directory, phase_id)
                        ),
                    },
                )
                view = read_logbook(directory)
            pending = pending_in_focus(
                view, directory, phase_id, reference_for_phase(directory, phase_id)
            )
            instructions = (
                engine_text(
                    "review.procedure", language, phase=phase_id, items=", ".join(pending) or "—"
                )
                + "\n"
                + engine_text("review.run.instructions", language)
            )
            if reference is not None:
                data, _ = reference
                instructions += "\n" + engine_text("review.relation.instructions", language)
                instructions += "\n" + _wrapped(
                    "framework reference",
                    engine_text(
                        "review.relation.reference",
                        language,
                        framework=data["framework"],
                        version=data["version"],
                        ids=", ".join(row["id"] for row in data["controls"]),
                    ),
                )
                if data.get("review_focus"):
                    focus = data["review_focus"]
                    instructions += "\n" + _wrapped(
                        "review focus",
                        engine_text(
                            "review.focus",
                            language,
                            evidence=", ".join(focus["evidence"]),
                            resources=", ".join(focus.get("resources", ())) or "—",
                        ),
                    )
            current = current_full_snapshot(read_logbook(directory))
            snapshot_line = (
                ""
                if current is None
                else engine_text("review.snapshot_used", language, snapshot=current) + "\n"
            )
            response = notice + "\n" + snapshot_line + instructions
            model_gate(response)
            return response
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    @server.tool(structured_output=False)
    def review_item_propose(
        phase_id: str,
        item_id: str,
        basis: ItemBasis,
        conclusion: str | None = None,
        reason: str | None = None,
        citations: list[dict] | None = None,
    ) -> str:
        """Save an item proposal. For 1.3, name the scope decision ID in the reason."""
        directory, language = context()
        region_item = (phase_id, item_id) == ("phase-1", "1.3")
        if basis == "auditor_declaration" and not region_item:
            raise ValueError("auditor declaration proposals are only supported for region scope")
        citations = [resolve_citation_input(c, directory) for c in citations or ()] or citations

        def region_decision(view: LogbookView) -> tuple[str, ...]:
            decision = recorded_region_scope(view)
            if decision is None or decision[0].id not in re.findall(
                r"\b[0-9a-f]{32}\b", reason or ""
            ):
                raise ValueError("auditor declaration proposal requires a scope decision reason")
            if citations:
                raise ValueError("an auditor declaration proposal cannot claim evidence")
            return decision[1]

        def guard(view: LogbookView) -> None:
            phase = get_phase(phase_id)
            require_phase_prerequisite(directory, phase_id, view)
            if phase_status(phase_id, view) is not PhaseStatus.in_progress:
                raise ValueError("phase is not in progress")
            require_open_run(view, directory, phase_id, reference_for_phase(directory, phase_id))
            if item_id not in {item.id for item in phase.items}:
                raise ValueError("unknown phase item")
            state = summarize_phase(phase_id, view, directory)
            point = next(row for row in state.items if row.item_id == item_id)
            if point.state is not PointState.pending:
                raise ValueError("item already addressed by the auditor")
            proposals, rejected = proposal_status(view, phase_id)
            if item_id in proposals or item_id in rejected:
                raise ValueError("item already proposed or rejected")
            focus = focus_for_run(view, phase_id, reference_for_phase(directory, phase_id))
            if not item_in_focus(next(i for i in phase.items if i.id == item_id), focus):
                raise ValueError("outside the review focus")
            if basis == "auditor_declaration":
                if region_decision(view) != confirmed_regions:
                    raise ValueError("proposal changed")
            elif region_item and recorded_region_scope(view) is not None:
                raise ValueError("region scope must use the auditor declaration basis")
            elif basis == "evidence":
                checks = [
                    (
                        SnapshotCitation.model_validate(c),
                        check_citation(directory, SnapshotCitation.model_validate(c)),
                    )
                    for c in citations or ()
                ]
                if not has_item_evidence(phase_id, item_id, checks):
                    raise ValueError("item requires collected snapshot evidence")
                if not within_focus(
                    directory,
                    focus,
                    tuple(SnapshotCitation.model_validate(c) for c in citations or ()),
                ):
                    raise ValueError("outside the review focus")
            elif citations:
                raise ValueError("a limitation or not applicable proposal cannot claim evidence")

        try:
            view = read_logbook(directory)
            confirmed_regions = region_decision(view) if basis == "auditor_declaration" else ()
            if confirmed_regions:
                conclusion = engine_text(
                    "region_scope.conclusion", language, regions=", ".join(confirmed_regions)
                )
            notice = stale_citations(
                view,
                [SnapshotCitation.model_validate(c) for c in citations or ()],
                language,
            )
            # The proposal itself declares a citation to a snapshot that is not the current one.
            if notice is not None:
                if conclusion:
                    conclusion = f"{conclusion} {notice}"
                else:
                    reason = f"{reason} {notice}" if reason else notice
            entry = append(
                directory,
                {
                    "type": "item_proposed",
                    "phase_id": phase_id,
                    "item_id": item_id,
                    "basis": basis,
                    "conclusion": conclusion,
                    "reason": reason,
                    "citations": citations or [],
                    "origin": "agent_proposed",
                },
                guard=guard,
            )
            saved = engine_text("review.saved", language, item=item_id, proposal=entry.id)
            return saved if notice is None else f"{saved}\n{notice}"
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    def prepare(proposal_id: str) -> ItemProposed | str:
        directory, language = context()
        view = read_logbook(directory)
        row = view.by_id(proposal_id)
        if row is None or row.retracted or not isinstance(row.entry, ItemProposed):
            return engine_text("review.missing", language)
        proposal = row.entry
        proposals, _ = proposal_status(view, proposal.phase_id)
        if proposals.get(proposal.item_id) != proposal:
            return engine_text("review.missing", language)
        return proposal

    def question(proposal: ItemProposed | str, action: str) -> Elicit[_Decision] | None:
        if isinstance(proposal, str):
            return None
        _, language = context()
        reference = confirmation_reference(action, proposal.model_dump_json())
        message = engine_text(
            "review.confirm",
            language,
            action=engine_text(f"review.{action}", language),
            item=proposal.item_id,
            basis=proposal.basis,
            detail=confirmation_value(proposal.conclusion or proposal.reason or ""),
            reference=reference,
        )
        return ask_confirmation(message, _Decision)

    async def accept_question(
        proposal: Annotated[ItemProposed | str, Resolve(prepare)],
    ) -> Elicit[_Decision] | None:
        return question(proposal, "accept")

    async def reject_question(
        proposal: Annotated[ItemProposed | str, Resolve(prepare)],
    ) -> Elicit[_Decision] | None:
        return question(proposal, "reject")

    @server.tool(structured_output=False)
    def review_item_accept(
        proposal: Annotated[ItemProposed | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(accept_question)],
        proposal_id: str,
    ) -> str:
        """Ask the auditor before turning one assistant proposal into an addressed item."""
        if isinstance(proposal, str):
            return proposal
        answer = accepted_reply(reply)
        if answer is None or answer.decision != "Confirm":
            return non_acceptance_message(reply, language=decision_language())
        directory, language = context()
        if prepare(proposal_id) != proposal:
            return engine_text("review.missing", language)
        try:
            if not item_proposal_in_focus(
                read_logbook(directory),
                directory,
                proposal.phase_id,
                reference_for_phase(directory, proposal.phase_id),
                proposal,
            ):
                raise ValueError("outside the review focus")
            record_resolution(
                directory,
                proposal.phase_id,
                proposal.item_id,
                basis=proposal.basis,
                conclusion=proposal.conclusion,
                reason=proposal.reason,
                citations=[citation.model_dump() for citation in proposal.citations],
                origin="agent_proposed",
                expected_proposal=proposal,
            )
            return engine_text("review.accepted", language, item=proposal.item_id)
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    @server.tool(structured_output=False)
    def review_item_reject(
        proposal: Annotated[ItemProposed | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(reject_question)],
        proposal_id: str,
        reason: str | None = None,
    ) -> str:
        """Ask the auditor before rejecting one proposal; preserve the rejection history."""
        if isinstance(proposal, str):
            return proposal
        answer = accepted_reply(reply)
        if answer is None or answer.decision != "Confirm":
            return non_acceptance_message(reply, language=decision_language())
        directory, language = context()
        try:

            def guard(view: LogbookView) -> None:
                live, _ = proposal_status(view, proposal.phase_id)
                if live.get(proposal.item_id) != proposal:
                    raise ValueError("proposal changed")

            append(
                directory,
                {
                    "type": "item_proposal_rejected",
                    "proposal_id": proposal_id,
                    "phase_id": proposal.phase_id,
                    "item_id": proposal.item_id,
                    "reason": reason,
                },
                guard=guard,
            )
            return engine_text("review.rejected", language, item=proposal.item_id)
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)
