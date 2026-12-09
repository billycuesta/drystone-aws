"""Build the extractor's trusted project metadata from local engine state."""

from dataclasses import dataclass
from pathlib import Path

from drystone.logbook.citations import ArtefactCitation
from drystone.logbook.models import (
    ItemReviewed,
    LiveRead,
    Note,
    PhaseClosed,
    PhaseReopened,
    PhaseStarted,
    SnapshotCollected,
)
from drystone.logbook.store import LogbookView, read_logbook
from drystone.phases.loader import get_phase
from drystone.phases.progress import summarize_phase
from drystone.project.snapshots import current_snapshot
from drystone.project.store import ProjectError, load_project

from .privacy import hide_snapshot_account, live_citation_token, safe_snapshot_citation, safe_text


def active_phase_opening(project: Path) -> PhaseStarted | PhaseReopened | None:
    """Use the latest lifecycle entry to identify this opening of the selected phase."""
    try:
        phase_id = load_project(project.name, base=project.parent).active_phase
    except ProjectError:
        return None
    if phase_id is not None:
        for entry in reversed(read_logbook(project).entries):
            if isinstance(entry, (PhaseStarted, PhaseReopened, PhaseClosed)) and (
                entry.phase_id == phase_id
            ):
                return None if isinstance(entry, PhaseClosed) else entry
    return None


@dataclass(frozen=True)
class PhaseEvidence:
    opening_id: str | None
    emitted: frozenset[str]

    def for_phase(
        self, opening: PhaseStarted | PhaseReopened | None, phase_id: str | None
    ) -> frozenset[str]:
        if opening is not None and opening.id == self.opening_id and opening.phase_id == phase_id:
            return self.emitted
        return frozenset()


def current_item_reviews(view: LogbookView) -> dict[tuple[str, str], ItemReviewed]:
    # The deciding entry for item state may be a finding, rather than a review.
    return {
        (row.entry.phase_id, row.entry.item_id): row.entry
        for row in view.by_type("item_reviewed")
        if not row.retracted and isinstance(row.entry, ItemReviewed)
    }


def _active_phase(project: Path, phase_id: str, view: LogbookView) -> dict:
    phase = get_phase(phase_id)
    progress = summarize_phase(phase_id, view, project)
    reviews = current_item_reviews(view)
    return {
        "id": safe_text(phase.id),
        "title": safe_text(phase.title),
        "items": [
            {
                "id": safe_text(item.id),
                "title": safe_text(item.title),
                "required": item.required,
                "state": result.state.value,
                "basis": result.basis,
                "review_entry_id": review.id
                if (review := reviews.get((phase_id, item.id)))
                else None,
                "review_conclusion": safe_text(review.conclusion)[:2000]
                if review and review.conclusion
                else None,
            }
            for item, result in zip(phase.items, progress.items, strict=True)
        ],
    }


def current_snapshot_citations(project: Path) -> frozenset[str]:
    """Expose evidence identifiers only, retaining each entry's actual snapshot provenance."""
    try:
        current = current_snapshot(project)
    except (OSError, ValueError):
        # An unavailable snapshot should not prevent recording non-evidence annotations.
        return frozenset()
    return frozenset(
        token
        for (key, region), (_, snapshot) in (current or {}).items()
        if (token := safe_snapshot_citation(snapshot, key, region)) is not None
    )


def live_read_citations(view: LogbookView) -> dict[str, str]:
    """List only project-logged live result references; never send their contents."""
    outcomes: dict[str, str] = {}
    for row in view.by_type("live_read"):
        entry = row.entry
        if (
            row.retracted
            or not isinstance(entry, LiveRead)
            or entry.outcome not in {"success", "failed"}
        ):
            continue
        for citation in entry.citations:
            if isinstance(citation, ArtefactCitation) and (
                token := live_citation_token(citation.path)
            ):
                outcomes[token] = entry.outcome
    return outcomes


def project_context(project: Path) -> dict:
    saved = load_project(project.name, base=project.parent)
    view = read_logbook(project)
    # Same full-snapshot selection as current_snapshot; naming it requires no evidence reads.
    snapshot = next(
        (
            entry.snapshot
            for entry in reversed(view.entries)
            if isinstance(entry, SnapshotCollected) and entry.kind == "full"
        ),
        None,
    )
    notes = [
        row.entry
        for row in view.by_type("note")
        if not row.retracted and isinstance(row.entry, Note)
    ]
    findings = view.findings()
    return {
        "active_phase": _active_phase(project, saved.active_phase, view)
        if saved.active_phase
        else None,
        "current_snapshot": safe_text(hide_snapshot_account(snapshot)) if snapshot else None,
        "live_read_citations": live_read_citations(view),
        "pending_proposed_findings": [
            {"id": finding_id, "title": safe_text(state.proposal.title)}
            for finding_id, state in findings.items()
            if state.undecided
        ],
        "discarded_findings": [
            {"id": finding_id, "title": safe_text(state.proposal.title)}
            for finding_id, state in findings.items()
            if state.discard is not None
        ],
        "accepted_findings": [
            {"id": finding_id, "title": safe_text(accepted.title), "basis": accepted.basis}
            for finding_id, state in findings.items()
            if (accepted := state.accepted) is not None
        ],
        "findings_to_revalidate": [
            {"id": finding_id, "title": safe_text((state.accepted or state.proposal).title)}
            for finding_id, state in findings.items()
            if state.needs_revalidation
        ],
        "open_client_questions": [
            {
                "id": state.request.id,
                "question": safe_text(state.request.question),
                "unblocks": safe_text(state.request.unblocks),
            }
            for state in view.client_questions().values()
            if state.is_open
        ],
        "recent_notes": [
            {"id": note.id, "text": safe_text(note.text)[:200]} for note in notes[-10:]
        ],
    }
