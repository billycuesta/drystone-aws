"""Per-run framework control relations: proposals, decisions and ID-only annex."""

import re
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field

from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.models import ItemProposed, ItemReviewed, ReviewRelationProposed
from drystone.logbook.store import LogbookView, append, has_collected_evidence, read_logbook
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_reference,
    confirmation_value,
    non_acceptance_message,
    protect_confirmation,
)
from drystone.mcp.framework import reference_for_phase
from drystone.mcp.i18n import engine_text, review_refusal
from drystone.mcp.reading import _wrapped
from drystone.mcp.review_focus import (
    focus_of,
    outside_focus,
    relation_citations,
    require_open_run,
    run_data,
    within_focus,
)
from drystone.phases.loader import get_phase
from drystone.phases.review import current_review_run, relation_status
from drystone.project.models import resolve_project_language
from drystone.project.store import load_project, project_dir


class _Decision(BaseModel):
    decision: Literal["Confirm", "Cancel"] = Field(title="Auditor decision / Decisión del auditor")


class RelationOutsideFocus(ValueError):
    """One relation cites evidence outside its control's focus; only that relation is refused."""

    def __init__(self, requirement: str, outside: tuple[str, ...], focus: tuple[str, ...]):
        super().__init__("outside the review focus")
        self.requirement = requirement
        self.outside = outside
        self.focus = focus


def check_relation_focus(
    directory: Path, framework: str, requirement_id: str, focus, cited: tuple
) -> None:
    if not within_focus(directory, focus, cited):
        raise RelationOutsideFocus(
            prefixed(framework, requirement_id),
            outside_focus(focus, cited),
            tuple(sorted((focus or {}).get("evidence", ()))),
        )


def focus_refusal(exc: RelationOutsideFocus, language: str) -> str:
    return engine_text(
        "review.relation.outside_focus",
        language,
        requirement=exc.requirement,
        outside=", ".join(exc.outside) or "—",
        focus=", ".join(exc.focus) or "—",
    )


def prefixed(framework: str, requirement_id: str) -> str:
    """Display an id with a stable framework prefix, never control text."""
    prefix = re.sub(r"[^a-z0-9]+", "-", framework.casefold()).strip("-") or "framework"
    return (
        requirement_id if requirement_id.startswith(prefix + ":") else f"{prefix}:{requirement_id}"
    )


def run_reference(view: LogbookView, directory: Path, phase_id: str):
    run = current_review_run(view, phase_id)
    reference = reference_for_phase(directory, phase_id)
    if run is None or reference is None or run.source_hash != reference[1]:
        raise ValueError("no matching framework reference for this review run")
    if (run.framework, run.version) != (reference[0]["framework"], reference[0]["version"]):
        raise ValueError("framework reference changed during review")
    return run, reference[0]


def register_relation_tools(server: MCPServer, slug: str, root: Path) -> None:
    def decision_language() -> str:
        return resolve_project_language(load_project(slug, base=root).language)

    for name in ("review_relation_accept", "review_relation_reject"):
        protect_confirmation(
            server,
            name,
            stale=lambda: engine_text("review.relation.stale", decision_language()),
            language=decision_language,
        )

    def context():
        return (
            project_dir(slug, base=root),
            resolve_project_language(load_project(slug, base=root).language),
        )

    @server.tool(structured_output=False)
    def review_relation_propose(
        phase_id: str,
        requirement_id: str,
        state: Literal["supported", "contradicted", "not_determinable"],
        explanation: str,
        item_ids: list[str] | None = None,
        finding_ids: list[str] | None = None,
    ) -> str:
        """Propose a cited, non-verdict relation to a framework control in this run's reference."""
        directory, language = context()
        try:

            def guard(view: LogbookView) -> None:
                require_open_run(
                    view, directory, phase_id, reference_for_phase(directory, phase_id)
                )
                run, ref = run_reference(view, directory, phase_id)
                if any(
                    row.entry.type == "review_annex" and row.entry.run_id == run.id
                    for row in view.current
                ):
                    raise ValueError("run annex already recorded")
                if requirement_id not in {row["id"] for row in ref["controls"]}:
                    raise ValueError("unknown framework control id in loaded reference")
                if not explanation.strip():
                    raise ValueError("explanation is required")
                prior = [
                    row.entry
                    for row in view.current
                    if isinstance(row.entry, ReviewRelationProposed) and row.entry.run_id == run.id
                ]
                if any(row.requirement_id == requirement_id for row in prior):
                    raise ValueError("framework control already proposed in this run")
                known_items = {item.id for item in get_phase(phase_id).items}
                if not (item_ids or finding_ids) or any(
                    item not in known_items for item in item_ids or ()
                ):
                    raise ValueError("relation needs valid phase item or finding ids")
                findings = view.findings()
                if any(
                    fid not in findings
                    or findings[fid].proposal.phase_id != phase_id
                    or not (findings[fid].undecided or findings[fid].accepted)
                    for fid in finding_ids or ()
                ):
                    raise ValueError("finding must be proposed or accepted in this phase")
                cited = relation_citations(view, phase_id, item_ids or (), finding_ids or ())
                check_relation_focus(
                    directory,
                    ref["framework"],
                    requirement_id,
                    focus_of(ref, requirement_id),
                    cited,
                )
                if state == "contradicted" and not finding_ids:
                    raise ValueError(
                        "contradicted relation requires a proposed or accepted finding"
                    )
                if state == "supported":
                    cited = [
                        entry
                        for row in view.current
                        for entry in (row.entry,)
                        if not row.retracted
                        and isinstance(entry, (ItemProposed, ItemReviewed))
                        and entry.phase_id == phase_id
                        and entry.item_id in (item_ids or ())
                        and entry.basis == "evidence"
                    ]
                    cited.extend(findings[fid].citation_entry for fid in finding_ids or ())
                    if not any(
                        has_collected_evidence(
                            tuple(
                                (citation, check_citation(directory, citation))
                                for citation in entry.citations
                                if isinstance(citation, SnapshotCitation)
                            )
                        )
                        for entry in cited
                    ):
                        raise ValueError("supported relation requires cited collected AWS evidence")

            view = read_logbook(directory)
            require_open_run(view, directory, phase_id, reference_for_phase(directory, phase_id))
            run, ref = run_reference(view, directory, phase_id)
            entry = append(
                directory,
                {
                    "type": "review_relation_proposed",
                    "run_id": run.id,
                    "phase_id": phase_id,
                    "framework": ref["framework"],
                    "version": ref["version"],
                    "requirement_id": requirement_id,
                    "state": state,
                    "explanation": explanation,
                    "item_ids": item_ids or [],
                    "finding_ids": finding_ids or [],
                },
                guard=guard,
            )
            return _wrapped(
                "framework reference",
                engine_text(
                    "review.relation.saved",
                    language,
                    requirement=prefixed(entry.framework, entry.requirement_id),
                ),
            )
        except RelationOutsideFocus as exc:
            return focus_refusal(exc, language)
        except (ValueError, OSError) as exc:
            refusal = review_refusal(exc, language)
            if str(exc) == "unknown framework control id in loaded reference":
                return refusal + "\n" + _wrapped("framework reference", requirement_id)
            return refusal

    @server.tool(structured_output=False)
    def review_annex_record(phase_id: str, requirement_ids: list[str]) -> str:
        """Record exactly once the IDs not reviewed in this run, without reasons."""
        directory, language = context()
        try:

            def guard(view: LogbookView) -> None:
                run, ref = run_reference(view, directory, phase_id)
                if any(
                    row.entry.type == "review_annex" and row.entry.run_id == run.id
                    for row in view.current
                ):
                    raise ValueError("annex already recorded for this run")
                known = {row["id"] for row in ref["controls"]}
                reviewed = {
                    row.entry.requirement_id
                    for row in view.current
                    if isinstance(row.entry, ReviewRelationProposed)
                    and row.entry.run_id == run.id
                    and not row.retracted
                }
                if (
                    len(requirement_ids) != len(set(requirement_ids))
                    or set(requirement_ids) != known - reviewed
                ):
                    raise ValueError(
                        "annex must list each unreviewed framework control id exactly once"
                    )

            view = read_logbook(directory)
            run, ref = run_reference(view, directory, phase_id)
            entry = append(
                directory,
                {
                    "type": "review_annex",
                    "run_id": run.id,
                    "phase_id": phase_id,
                    "framework": ref["framework"],
                    "version": ref["version"],
                    "requirement_ids": requirement_ids,
                },
                guard=guard,
            )
            return _wrapped(
                "framework reference",
                engine_text(
                    "review.relation.annex_saved",
                    language,
                    ids=", ".join(prefixed(ref["framework"], rid) for rid in entry.requirement_ids)
                    or "—",
                ),
            )
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    def prepare(proposal_id: str) -> ReviewRelationProposed | str:
        directory, language = context()
        view = read_logbook(directory)
        row = view.by_id(proposal_id)
        if row is None or row.retracted or not isinstance(row.entry, ReviewRelationProposed):
            return engine_text("review.relation.missing", language)
        proposal = row.entry
        pending, _, _ = relation_status(view, proposal.run_id)
        if pending.get(proposal.requirement_id) != proposal:
            return engine_text("review.relation.missing", language)
        return proposal

    def question(proposal: ReviewRelationProposed | str, action: str) -> Elicit[_Decision] | None:
        if isinstance(proposal, str):
            return None
        _, language = context()
        return ask_confirmation(
            engine_text(
                "review.relation.confirm",
                language,
                action=engine_text(f"review.{action}", language),
                requirement=confirmation_value(
                    prefixed(proposal.framework, proposal.requirement_id)
                ),
                state=proposal.state,
                explanation=confirmation_value(proposal.explanation),
                reference=confirmation_reference(action, proposal.model_dump_json()),
            ),
            _Decision,
        )

    async def accept_question(
        proposal: Annotated[ReviewRelationProposed | str, Resolve(prepare)],
    ) -> Elicit[_Decision] | None:
        return question(proposal, "accept")

    async def reject_question(
        proposal: Annotated[ReviewRelationProposed | str, Resolve(prepare)],
    ) -> Elicit[_Decision] | None:
        return question(proposal, "reject")

    def decide(proposal: ReviewRelationProposed | str, reply, proposal_id: str, action: str) -> str:
        if isinstance(proposal, str):
            return proposal
        answer = accepted_reply(reply)
        if answer is None or answer.decision != "Confirm":
            return non_acceptance_message(reply, language=decision_language())
        directory, language = context()
        if action == "accept":
            try:
                view = read_logbook(directory)
                reference = reference_for_phase(directory, proposal.phase_id)
                data = run_data(view, proposal.phase_id, reference)
                cited = relation_citations(
                    view, proposal.phase_id, proposal.item_ids, proposal.finding_ids
                )
                check_relation_focus(
                    directory,
                    proposal.framework,
                    proposal.requirement_id,
                    focus_of(data, proposal.requirement_id),
                    cited,
                )
            except RelationOutsideFocus as exc:
                return focus_refusal(exc, language)
            except ValueError as exc:
                return review_refusal(exc, language)
        try:

            def guard(view: LogbookView) -> None:
                pending, _, _ = relation_status(view, proposal.run_id)
                if pending.get(proposal.requirement_id) != proposal:
                    raise ValueError("relation changed")

            append(
                directory,
                {
                    "type": f"review_relation_{action}ed",
                    "proposal_id": proposal_id,
                    "run_id": proposal.run_id,
                },
                guard=guard,
            )
            return _wrapped(
                "framework reference",
                engine_text(
                    "review.relation.decided",
                    language,
                    requirement=prefixed(proposal.framework, proposal.requirement_id),
                ),
            )
        except (ValueError, OSError):
            return engine_text("review.relation.missing", language)

    @server.tool(structured_output=False)
    def review_relation_accept(
        proposal_id: str,
        proposal: Annotated[ReviewRelationProposed | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(accept_question)],
    ) -> str:
        """Auditor-confirm one relation, without declaring compliance."""
        return decide(proposal, reply, proposal_id, "accept")

    @server.tool(structured_output=False)
    def review_relation_reject(
        proposal_id: str,
        proposal: Annotated[ReviewRelationProposed | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(reject_question)],
    ) -> str:
        """Auditor-reject one relation, retaining its history."""
        return decide(proposal, reply, proposal_id, "reject")
