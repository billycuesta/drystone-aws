"""One-phase review summary and auditor-confirmed bulk decisions."""

import re
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field

from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.models import ItemProposed, ReviewQuestion, ReviewRelationProposed
from drystone.logbook.store import LogbookView, append, has_collected_evidence, read_logbook
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_reference,
    confirmation_value,
    non_acceptance_message,
    protect_confirmation,
)
from drystone.mcp.findings import _Acceptance, _record_accepted
from drystone.mcp.framework import reference_for_phase
from drystone.mcp.i18n import engine_text, review_refusal
from drystone.mcp.phase_review import current_full_snapshot, stale_citations
from drystone.mcp.reading import _wrapped
from drystone.mcp.relations import prefixed
from drystone.mcp.review_focus import (
    focus_for_run,
    focus_of,
    item_proposal_in_focus,
    pending_in_focus,
    pending_outside_focus,
    relation_citations,
    require_open_run,
    review_run_open,
    run_data,
    within_focus,
)
from drystone.phases.loader import get_phase
from drystone.phases.progress import (
    PhaseStatus,
    PointState,
    phase_status,
    record_resolution,
    summarize_phase,
)
from drystone.phases.review import (
    current_review_run,
    pending_review_relations,
    proposal_status,
    relation_status,
)
from drystone.privacy.account_aliases import resolve_citation_input
from drystone.project.models import resolve_project_language
from drystone.project.store import load_project, project_dir

_RUN = "automatic_phase_review"


class _Decision(BaseModel):
    decision: Literal["Confirm", "Cancel"] = Field(title="Auditor decision / Decisión del auditor")


def _pending(view: LogbookView, phase_id: str) -> tuple[ItemProposed, ...]:
    live, _ = proposal_status(view, phase_id)
    return tuple(sorted(live.values(), key=lambda row: row.seq))


def _findings(view: LogbookView, phase_id: str):
    run = current_review_run(view, phase_id)
    return tuple(
        state
        for state in view.findings().values()
        if state.proposal.phase_id == phase_id
        and state.proposal.source_turn_id == _RUN
        and state.proposal.origin == "agent_proposed"
        and (
            run is None
            or state.proposal.seq > run.seq
            or state.undecided
            or (state.accepted is not None and state.accepted.seq > run.seq)
            or (state.discard is not None and state.discard.seq > run.seq)
        )
    )


def _questions(view: LogbookView, phase_id: str) -> tuple[ReviewQuestion, ...]:
    return tuple(
        state.request
        for state in view.client_questions().values()
        if isinstance(state.request, ReviewQuestion)
        and state.request.phase_id == phase_id
        and state.is_open
    )


def _proposal_in_focus(view, directory, phase_id, reference, proposal) -> bool:
    """Re-check a pending proposal against the focus it would be accepted under."""
    if isinstance(proposal, ItemProposed):
        return item_proposal_in_focus(view, directory, phase_id, reference, proposal)
    if isinstance(proposal, ReviewRelationProposed):
        return within_focus(
            directory,
            focus_of(run_data(view, phase_id, reference), proposal.requirement_id),
            relation_citations(view, phase_id, proposal.item_ids, proposal.finding_ids),
        )
    state = view.findings().get(proposal.finding_id)
    return state is None or within_focus(
        directory, focus_for_run(view, phase_id, reference), state.citation_entry.citations
    )


def _confirmation_line(row) -> str:
    """One escaped line per proposal so the auditor sees what each decision covers."""
    if isinstance(row, ItemProposed):
        label, kind, detail = row.item_id, row.basis, row.conclusion or row.reason or ""
    elif isinstance(row, ReviewRelationProposed):
        label = prefixed(row.framework, row.requirement_id)
        kind, detail = row.state, row.explanation
    else:
        label, kind, detail = row.finding_id, row.severity, row.title
    return f"- {confirmation_value(label)} ({row.id}) {kind}: {confirmation_value(detail)}"


def _accepts_on_collected_evidence(directory: Path, view: LogbookView, proposal) -> bool:
    """A bulk acceptance of a finding needs the checks finding_accept applies to evidence."""
    state = view.findings().get(proposal.finding_id)
    if state is None:
        return False
    checks = tuple((c, check_citation(directory, c)) for c in state.citation_entry.citations)
    return has_collected_evidence(checks) and all(check.exists for _, check in checks)


def register_whole_run(server: MCPServer, slug: str, root: Path) -> None:
    def decision_language() -> str:
        return resolve_project_language(load_project(slug, base=root).language)

    for tool in (
        "review_run_accept_all",
        "review_run_reject_all",
        "review_item_retry",
        "review_run_end",
    ):
        protect_confirmation(
            server,
            tool,
            stale=lambda: engine_text("review.run.stale", decision_language()),
            language=decision_language,
        )

    def context():
        directory = project_dir(slug, base=root)
        language = resolve_project_language(load_project(slug, base=root).language)
        return directory, language

    def retry_prepare(phase_id: str, item_id: str) -> str | tuple[str, str]:
        directory, language = context()
        try:
            if item_id not in {item.id for item in get_phase(phase_id).items}:
                return engine_text("review.run.stale", language)
            view = read_logbook(directory)
            if phase_status(phase_id, view) is not PhaseStatus.in_progress:
                return engine_text("review.run.stale", language)
            _, rejected = proposal_status(view, phase_id)
            if item_id not in rejected:
                return engine_text("review.run.stale", language)
            return phase_id, item_id
        except (ValueError, OSError):
            return engine_text("review.run.stale", language)

    async def retry_question(
        target: Annotated[str | tuple[str, str], Resolve(retry_prepare)],
    ) -> Elicit[_Decision] | None:
        if isinstance(target, str):
            return None
        _, language = context()
        return ask_confirmation(
            engine_text(
                "review.run.retry_confirm",
                language,
                item=target[1],
                reference=confirmation_reference("retry", *target),
            ),
            _Decision,
        )

    @server.tool(structured_output=False)
    def review_item_retry(
        phase_id: str,
        item_id: str,
        target: Annotated[str | tuple[str, str], Resolve(retry_prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(retry_question)],
    ) -> str:
        """Only the auditor can permit reconsidering a rejected item."""
        if isinstance(target, str):
            return target
        answer = accepted_reply(reply)
        if answer is None or answer.decision != "Confirm":
            return non_acceptance_message(reply, language=decision_language())
        directory, language = context()
        try:

            def guard(view: LogbookView) -> None:
                _, rejected = proposal_status(view, phase_id)
                if (
                    item_id not in rejected
                    or phase_status(phase_id, view) is not PhaseStatus.in_progress
                ):
                    raise ValueError("review changed")

            append(
                directory,
                {"type": "review_retry_authorized", "phase_id": phase_id, "item_id": item_id},
                guard=guard,
            )
            return engine_text("review.run.retry_saved", language, item=item_id)
        except (ValueError, OSError):
            return engine_text("review.run.stale", language)

    def end_prepare(phase_id: str) -> str | tuple[str, str]:
        directory, language = context()
        try:
            view = read_logbook(directory)
            run = current_review_run(view, phase_id)
            if run is None or not review_run_open(
                view, directory, phase_id, reference_for_phase(directory, phase_id)
            ):
                return engine_text("review.run.none_open", language)
            return phase_id, run.id
        except (ValueError, OSError):
            return engine_text("review.run.stale", language)

    async def end_question(
        target: Annotated[str | tuple[str, str], Resolve(end_prepare)],
    ) -> Elicit[_Decision] | None:
        if isinstance(target, str):
            return None
        _, language = context()
        return ask_confirmation(engine_text("review.run.end_confirm", language), _Decision)

    @server.tool(structured_output=False)
    def review_run_end(
        phase_id: str,
        target: Annotated[str | tuple[str, str], Resolve(end_prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(end_question)],
    ) -> str:
        """Only the auditor can end an open review run; undecided proposals stay pending."""
        if isinstance(target, str):
            return target
        answer = accepted_reply(reply)
        if answer is None or answer.decision != "Confirm":
            return non_acceptance_message(reply, language=decision_language())
        directory, language = context()
        _, run_id = target

        def guard(view: LogbookView) -> None:
            run = current_review_run(view, phase_id)
            if (
                run is None
                or run.id != run_id
                or not review_run_open(
                    view, directory, phase_id, reference_for_phase(directory, phase_id)
                )
            ):
                raise ValueError("review changed")

        try:
            append(
                directory,
                {"type": "review_run_ended", "phase_id": phase_id, "run_id": run_id},
                guard=guard,
            )
            return engine_text("review.run.ended", language)
        except (ValueError, OSError):
            return engine_text("review.run.stale", language)

    @server.tool(structured_output=False)
    def review_item_question(phase_id: str, item_id: str, question: str, reason: str) -> str:
        """Record an AWS-evidence gap as an open question, not a treated item."""
        directory, language = context()

        def guard(view: LogbookView) -> None:
            phase = get_phase(phase_id)
            if phase_status(phase_id, view) is not PhaseStatus.in_progress:
                raise ValueError("phase is not in progress")
            require_open_run(view, directory, phase_id, reference_for_phase(directory, phase_id))
            if item_id not in {item.id for item in phase.items}:
                raise ValueError("unknown phase item")
            point = next(
                row
                for row in summarize_phase(phase_id, view, directory).items
                if row.item_id == item_id
            )
            if point.state is not PointState.pending:
                raise ValueError("item already addressed")
            if item_id not in pending_in_focus(
                view, directory, phase_id, reference_for_phase(directory, phase_id)
            ):
                raise ValueError("item already proposed, rejected or questioned")
            if not question.strip() or not reason.strip():
                raise ValueError("question and reason are required")

        try:
            entry = append(
                directory,
                {
                    "type": "review_question",
                    "phase_id": phase_id,
                    "item_id": item_id,
                    "question": question,
                    "why": reason,
                    "origin_id": item_id,
                    "unblocks": item_id,
                },
                guard=guard,
            )
            return engine_text(
                "review.run.question_saved", language, item=item_id, question=entry.id
            )
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    @server.tool(structured_output=False)
    def review_finding_propose(
        phase_id: str,
        item_id: str,
        title: str,
        description: str,
        severity: Literal["critical", "high", "medium", "low", "info"],
        citations: list[dict],
    ) -> str:
        """Record a cited assistant finding using the existing proposed-finding flow."""
        directory, language = context()
        citations = [resolve_citation_input(data, directory) for data in citations]

        def guard(view: LogbookView) -> None:
            if phase_status(phase_id, view) is not PhaseStatus.in_progress:
                raise ValueError("phase is not in progress")
            require_open_run(view, directory, phase_id, reference_for_phase(directory, phase_id))
            if item_id not in {item.id for item in get_phase(phase_id).items}:
                raise ValueError("unknown phase item")
            checks = tuple(
                (citation, check_citation(directory, citation))
                for data in citations
                for citation in (SnapshotCitation.model_validate(data),)
            )
            if not has_collected_evidence(checks):
                raise ValueError("finding requires collected snapshot evidence")
            if not within_focus(
                directory,
                focus_for_run(view, phase_id, reference_for_phase(directory, phase_id)),
                tuple(citation for citation, _ in checks),
            ):
                raise ValueError("outside the review focus")

        try:
            notice = stale_citations(
                read_logbook(directory),
                [SnapshotCitation.model_validate(c) for c in citations],
                language,
            )
            if notice is not None:
                description = f"{description} {notice}"
            entry = append(
                directory,
                {
                    "type": "proposed_finding",
                    "phase_id": phase_id,
                    "item_id": item_id,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "citations": citations,
                    "source_turn_id": _RUN,
                    "origin": "agent_proposed",
                },
                guard=guard,
            )
            saved = engine_text("review.run.finding_saved", language, finding=entry.finding_id)
            return saved if notice is None else f"{saved}\n{notice}"
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    @server.tool(structured_output=False)
    def review_run_summary(phase_id: str) -> str:
        """Summarize item and finding proposals and open questions for one phase."""
        directory, language = context()
        try:
            get_phase(phase_id)
            view = read_logbook(directory)
            items = [
                row
                for row in view.current
                if not row.retracted and getattr(row.entry, "phase_id", None) == phase_id
            ]
            run = current_review_run(view, phase_id)
            live = {entry.id for entry in _pending(view, phase_id)}
            recent_decisions = [
                row.entry for row in items if run is None or row.entry.seq > run.seq
            ]
            recent_rejections = {
                entry.proposal_id
                for entry in recent_decisions
                if entry.type == "item_proposal_rejected"
            }
            recent_accepts = {
                entry.item_id
                for entry in recent_decisions
                if entry.type == "item_reviewed" and entry.origin == "agent_proposed"
            }
            item_proposals = [
                row.entry
                for row in items
                if isinstance(row.entry, ItemProposed)
                and (
                    run is None
                    or row.entry.seq > run.seq
                    or row.entry.id in live
                    or row.entry.id in recent_rejections
                    or row.entry.item_id in recent_accepts
                )
            ]
            rejections = {
                row.entry.proposal_id for row in items if row.entry.type == "item_proposal_rejected"
            }
            accepted = {
                row.entry.item_id
                for row in items
                if row.entry.type == "item_reviewed" and row.entry.origin == "agent_proposed"
            }
            pending = [
                f"{entry.item_id} ({entry.id})" for entry in item_proposals if entry.id in live
            ]
            done = [
                f"{entry.item_id} ({entry.id})"
                for entry in item_proposals
                if entry.item_id in accepted and entry.id not in live and entry.id not in rejections
            ]
            rejected = [
                f"{entry.item_id} ({entry.id})"
                for entry in item_proposals
                if entry.id in rejections
            ]
            for state in _findings(view, phase_id):
                label = f"{state.proposal.finding_id} ({state.proposal.id})"
                if state.undecided:
                    pending.append(label)
                elif state.accepted:
                    done.append(label)
                else:
                    rejected.append(label)
            auditor_items = [
                row.entry.item_id
                for row in items
                if row.entry.type == "item_reviewed" and row.entry.origin == "auditor"
            ]
            questions = [
                f"{entry.item_id}: {entry.question} ({entry.id})"
                for entry in _questions(view, phase_id)
            ]
            summary = engine_text(
                "review.run.summary",
                language,
                phase=phase_id,
                pending=", ".join(pending) or "—",
                accepted=", ".join(done) or "—",
                rejected=", ".join(rejected) or "—",
                auditor=", ".join(auditor_items) or "—",
                questions="" if questions else "—",
            )
            current = current_full_snapshot(view)
            if current is not None:
                summary += "\n" + engine_text("review.snapshot_used", language, snapshot=current)
                cited = [c for entry in item_proposals for c in entry.citations] + [
                    c for state in _findings(view, phase_id) for c in state.proposal.citations
                ]
                notice = stale_citations(view, cited, language)
                if notice is not None:
                    summary += "\n" + notice
            outside = pending_outside_focus(
                view, directory, phase_id, reference_for_phase(directory, phase_id)
            )
            if outside:
                summary += "\n" + _wrapped(
                    "review focus",
                    engine_text("review.focus.annex", language, ids=", ".join(outside)),
                )
            if questions:
                safe_questions = re.sub(
                    r"(?<!\d)\d{12}(?!\d)", "[account id]", "; ".join(questions)
                )
                summary += "\n" + _wrapped("review question", safe_questions)
            if run is not None and (
                run.source_hash is not None or pending_review_relations(view, phase_id)
            ):
                live = pending_review_relations(view, phase_id)
                accepted_ids = {
                    row.entry.proposal_id
                    for row in view.current
                    if row.entry.type == "review_relation_accepted"
                    and not row.retracted
                    and row.entry.seq > run.seq
                }
                rejected_ids = {
                    row.entry.proposal_id
                    for row in view.current
                    if row.entry.type == "review_relation_rejected"
                    and not row.retracted
                    and row.entry.seq > run.seq
                }
                relations = [
                    row.entry
                    for row in view.current
                    if isinstance(row.entry, ReviewRelationProposed)
                    and not row.retracted
                    and row.entry.phase_id == phase_id
                ]

                def labels(rows):
                    return (
                        ", ".join(
                            f"{prefixed(row.framework, row.requirement_id)} ({row.state}; {row.id})"
                            for row in rows
                        )
                        or "—"
                    )

                annex = next(
                    (
                        row.entry
                        for row in view.current
                        if row.entry.type == "review_annex"
                        and row.entry.run_id == run.id
                        and not row.retracted
                    ),
                    None,
                )
                summary += "\n" + _wrapped(
                    "framework reference",
                    engine_text(
                        "review.relation.summary",
                        language,
                        pending=labels(live),
                        accepted=labels(row for row in relations if row.id in accepted_ids),
                        rejected=labels(row for row in relations if row.id in rejected_ids),
                        annex=", ".join(
                            prefixed(annex.framework, rid) for rid in annex.requirement_ids
                        )
                        if annex
                        else "—",
                    ),
                )
            return summary
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    def prepare(phase_id: str) -> tuple[ItemProposed | object, ...] | str:
        directory, language = context()
        try:
            get_phase(phase_id)
            view = read_logbook(directory)
            relations = pending_review_relations(view, phase_id)
            return (
                *_pending(view, phase_id),
                *(state.proposal for state in _findings(view, phase_id) if state.undecided),
                *relations,
            )
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    def question(
        proposals: tuple[ItemProposed | object, ...] | str, action: str
    ) -> Elicit[_Decision] | None:
        if isinstance(proposals, str) or not proposals:
            return None
        _, language = context()
        summary = "\n".join(_confirmation_line(row) for row in proposals)
        reference = confirmation_reference(action, *(row.model_dump_json() for row in proposals))
        message = engine_text(
            "review.run.confirm",
            language,
            action=engine_text(f"review.{action}", language),
            phase=proposals[0].phase_id,
            proposals=summary,
            reference=reference,
        )
        return ask_confirmation(message, _Decision)

    async def accept_question(
        proposals: Annotated[tuple[ItemProposed | object, ...] | str, Resolve(prepare)],
    ) -> Elicit[_Decision] | None:
        return question(proposals, "accept")

    async def reject_question(
        proposals: Annotated[tuple[ItemProposed | object, ...] | str, Resolve(prepare)],
    ) -> Elicit[_Decision] | None:
        return question(proposals, "reject")

    def decide(proposals, reply, phase_id: str, action: str) -> str:
        directory, language = context()
        if isinstance(proposals, str):
            return proposals
        if not proposals:
            return engine_text("review.run.empty", language)
        answer = accepted_reply(reply)
        if answer is None or answer.decision != "Confirm":
            return non_acceptance_message(reply, language=language)
        if prepare(phase_id) != proposals:
            return engine_text("review.run.stale", language)
        if action == "accept":
            try:
                view = read_logbook(directory)
                reference = reference_for_phase(directory, phase_id)
                if not all(
                    _proposal_in_focus(view, directory, phase_id, reference, proposal)
                    for proposal in proposals
                ):
                    raise ValueError("outside the review focus")
                if not all(
                    _accepts_on_collected_evidence(directory, view, proposal)
                    for proposal in proposals
                    if not isinstance(proposal, (ItemProposed, ReviewRelationProposed))
                ):
                    raise ValueError("a proposed finding lacks cited collected evidence")
            except (ValueError, OSError) as exc:
                return review_refusal(exc, language)
        count = 0
        try:
            for proposal in proposals:
                if isinstance(proposal, ItemProposed):
                    if action == "accept":
                        record_resolution(
                            directory,
                            phase_id,
                            proposal.item_id,
                            basis=proposal.basis,
                            conclusion=proposal.conclusion,
                            reason=proposal.reason,
                            citations=[citation.model_dump() for citation in proposal.citations],
                            origin="agent_proposed",
                            expected_proposal=proposal,
                        )
                    else:

                        def guard(view: LogbookView, expected: ItemProposed = proposal) -> None:
                            live, _ = proposal_status(view, phase_id)
                            if live.get(expected.item_id) != expected:
                                raise ValueError("proposal changed")

                        append(
                            directory,
                            {
                                "type": "item_proposal_rejected",
                                "proposal_id": proposal.id,
                                "phase_id": phase_id,
                                "item_id": proposal.item_id,
                            },
                            guard=guard,
                        )
                elif isinstance(proposal, ReviewRelationProposed):

                    def guard(
                        view: LogbookView, expected: ReviewRelationProposed = proposal
                    ) -> None:
                        live, _, _ = relation_status(view, expected.run_id)
                        if live.get(expected.requirement_id) != expected:
                            raise ValueError("relation changed")

                    append(
                        directory,
                        {
                            "type": "review_relation_accepted"
                            if action == "accept"
                            else "review_relation_rejected",
                            "proposal_id": proposal.id,
                            "run_id": proposal.run_id,
                        },
                        guard=guard,
                    )
                else:
                    state = read_logbook(directory).findings().get(proposal.finding_id)
                    if state is None or state.proposal != proposal or not state.undecided:
                        raise ValueError("finding proposal changed")
                    if action == "accept":
                        _record_accepted(
                            directory,
                            _Acceptance(
                                proposal,
                                "evidence",
                                None,
                                language,
                                state.citation_entry.citations,
                                state.citation_entry.id,
                            ),
                        )
                    else:
                        append(
                            directory,
                            {
                                "type": "finding_discarded",
                                "finding_id": proposal.finding_id,
                                "reason": engine_text("review.run.rejection_reason", language),
                                "source_turn_id": _RUN,
                            },
                        )
                count += 1
            return engine_text("review.run.decided", language, count=count)
        except (ValueError, OSError) as exc:
            return review_refusal(exc, language)

    @server.tool(structured_output=False)
    def review_run_accept_all(
        phase_id: str,
        proposals: Annotated[tuple[ItemProposed | object, ...] | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(accept_question)],
    ) -> str:
        """Confirm one bulk decision for all pending proposals in this phase run."""
        return decide(proposals, reply, phase_id, "accept")

    @server.tool(structured_output=False)
    def review_run_reject_all(
        phase_id: str,
        proposals: Annotated[tuple[ItemProposed | object, ...] | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_Decision], Resolve(reject_question)],
    ) -> str:
        """Confirm one bulk rejection for all pending proposals in this phase run."""
        return decide(proposals, reply, phase_id, "reject")
