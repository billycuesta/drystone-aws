"""Logbook-derived state for automatic phase item proposals."""

from pathlib import Path

from drystone.logbook.models import (
    ItemProposalRejected,
    ItemProposed,
    ItemReviewed,
    ReviewQuestion,
    ReviewRelationAccepted,
    ReviewRelationProposed,
    ReviewRelationRejected,
    ReviewRetryAuthorized,
    ReviewRunStarted,
)
from drystone.logbook.store import LogbookView
from drystone.phases.loader import get_phase
from drystone.phases.progress import PointState, summarize_phase


def current_review_run(view: LogbookView, phase_id: str) -> ReviewRunStarted | None:
    """The latest persisted review-start boundary for the phase."""
    return next(
        (
            row.entry
            for row in reversed(view.current)
            if not row.retracted
            and isinstance(row.entry, ReviewRunStarted)
            and row.entry.phase_id == phase_id
        ),
        None,
    )


def relation_status(
    view: LogbookView, run_id: str
) -> tuple[dict[str, ReviewRelationProposed], set[str], set[str]]:
    """Pending relations by requirement and accepted/rejected proposal IDs for one run."""
    pending: dict[str, ReviewRelationProposed] = {}
    accepted: set[str] = set()
    rejected: set[str] = set()
    for row in view.current:
        if row.retracted or getattr(row.entry, "run_id", None) != run_id:
            continue
        entry = row.entry
        if isinstance(entry, ReviewRelationProposed):
            pending[entry.requirement_id] = entry
        elif isinstance(entry, (ReviewRelationAccepted, ReviewRelationRejected)):
            proposal = next((p for p in pending.values() if p.id == entry.proposal_id), None)
            if proposal is not None:
                pending.pop(proposal.requirement_id)
                (accepted if isinstance(entry, ReviewRelationAccepted) else rejected).add(
                    entry.proposal_id
                )
    return pending, accepted, rejected


def pending_review_relations(
    view: LogbookView, phase_id: str
) -> tuple[ReviewRelationProposed, ...]:
    """Undecided relations from every persisted run, including interrupted older runs."""
    runs = {
        row.entry.run_id
        for row in view.current
        if not row.retracted
        and isinstance(row.entry, ReviewRelationProposed)
        and row.entry.phase_id == phase_id
    }
    return tuple(
        sorted(
            (relation for run_id in runs for relation in relation_status(view, run_id)[0].values()),
            key=lambda relation: relation.seq,
        )
    )


def proposal_status(view: LogbookView, phase_id: str) -> tuple[dict[str, ItemProposed], set[str]]:
    """Live item proposals by item, and item ids with recorded rejections."""
    proposals: dict[str, ItemProposed] = {}
    rejected: set[str] = set()
    for row in view.current:
        if row.retracted or getattr(row.entry, "phase_id", None) != phase_id:
            continue
        entry = row.entry
        if isinstance(entry, ItemProposed):
            proposals[entry.item_id] = entry
        elif isinstance(entry, ItemProposalRejected):
            rejected.add(entry.item_id)
            if (
                proposal := proposals.get(entry.item_id)
            ) is not None and proposal.id == entry.proposal_id:
                proposals.pop(entry.item_id)
        elif isinstance(entry, ReviewRetryAuthorized):
            rejected.discard(entry.item_id)
        elif isinstance(entry, ItemReviewed):
            proposals.pop(entry.item_id, None)
    return proposals, rejected


def review_pending_items(view: LogbookView, directory: Path, phase_id: str) -> tuple[str, ...]:
    """Resume in catalog order, skipping addressed items, proposals and rejected items."""
    phase = get_phase(phase_id)
    summary = summarize_phase(phase_id, view, directory)
    proposals, rejected = proposal_status(view, phase_id)
    questions = {
        state.request.item_id
        for state in view.client_questions().values()
        if isinstance(state.request, ReviewQuestion)
        and state.request.phase_id == phase_id
        and state.is_open
    }
    return tuple(
        item.id
        for item, point in zip(phase.items, summary.items, strict=True)
        if point.state is PointState.pending
        and item.id not in proposals
        and item.id not in rejected
        and item.id not in questions
    )


def review_counts(view: LogbookView, directory: Path, phase_id: str) -> tuple[int, int, int]:
    """Number treated during the run, catalog items, and proposals awaiting the auditor."""
    summary = summarize_phase(phase_id, view, directory)
    proposals, _ = proposal_status(view, phase_id)
    questions = {
        state.request.item_id
        for state in view.client_questions().values()
        if isinstance(state.request, ReviewQuestion)
        and state.request.phase_id == phase_id
        and state.is_open
    }
    treated = sum(
        row.state not in (PointState.pending, PointState.revalidate) for row in summary.items
    )
    processed = sum(
        row.state is PointState.pending and (row.item_id in proposals or row.item_id in questions)
        for row in summary.items
    )
    return treated + processed, len(summary.items), len(proposals)
