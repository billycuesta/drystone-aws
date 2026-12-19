"""Review focus for framework references: evidence types and resources an automatic review may cite.

Evidence types are Drystone's own snapshot keys, read from the collectors that produce them.
Reference data is plain JSON (a validated copy); no framework text is interpreted here.
"""

from collections.abc import Iterator, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

from drystone.collect.aws import Ec2ImagesCollector, default_collectors
from drystone.collect.aws.inventory import inventory_collectors
from drystone.logbook.citations import Citation, SnapshotCitation, read_snapshot_entry
from drystone.logbook.models import ItemProposed, ItemReviewed, ReviewRunEnded
from drystone.phases.loader import get_phase
from drystone.phases.models import Item
from drystone.phases.review import (
    current_review_run,
    pending_review_relations,
    proposal_status,
    review_pending_items,
)


@lru_cache(maxsize=1)
def evidence_types() -> frozenset[str]:
    """Every snapshot key Drystone's collectors can produce, in the snapshot's own spelling."""
    # Full captures and retries bind the AMI collector to linked inventory separately.
    keys = set(Ec2ImagesCollector.produces)
    for collector in (*default_collectors(), *inventory_collectors()):
        keys.update(collector.produces)
    return frozenset(keys)


def sorted_evidence_types() -> tuple[str, ...]:
    return tuple(sorted(evidence_types()))


def focus_of(data: Mapping[str, Any] | None, control_id: str | None = None) -> dict | None:
    """Applicable focus: a control's own focus replaces the top-level one for that control."""
    if data is None:
        return None
    if control_id is not None:
        for control in data.get("controls", ()):
            if control.get("id") == control_id and "review_focus" in control:
                return control["review_focus"]
    return data.get("review_focus")


def has_focus(data: Mapping[str, Any]) -> bool:
    """Whether a reference carries any review focus, at top level or on a control."""
    return bool(data.get("review_focus")) or any(
        "review_focus" in control for control in data.get("controls", ())
    )


ENDED_REFERENCE_CHANGED = (
    "pending proposal of an ended review run: the framework reference changed; reject it now "
    "or accept it in a new review run"
)


def run_data(view, phase_id: str, reference: tuple[dict, str] | None) -> dict | None:
    """Reference data governing the phase's current run.

    A run bound to the stored reference uses it. An items-only run uses the stored
    reference's focus when it has one. A reference cannot change while a run is open, so
    a mismatch only concerns a closed run whose undecided proposals are still decided: that
    run fails closed if it was focused or the replacement has a focus, and is unrestricted
    otherwise.
    """
    run = current_review_run(view, phase_id)
    if run is None:
        return None
    if run.source_hash is None:
        return reference[0] if reference is not None and has_focus(reference[0]) else None
    if reference is not None and reference[1] == run.source_hash:
        return reference[0]
    if run.focused or (reference is not None and has_focus(reference[0])):
        if run_ended(view, run):
            raise ValueError(ENDED_REFERENCE_CHANGED)
        raise ValueError("no matching framework reference for this review run")
    return None


def focus_for_run(view, phase_id: str, reference: tuple[dict, str] | None) -> dict | None:
    """Top-level focus of the current run's reference; raises if the reference changed."""
    return focus_of(run_data(view, phase_id, reference))


def run_ended(view, run) -> bool:
    """Whether the auditor ended this run with review_run_end."""
    return any(
        isinstance(row.entry, ReviewRunEnded) and row.entry.run_id == run.id
        for row in view.current
        if not row.retracted
    )


def review_run_completed(view, directory: Path, phase_id: str, reference) -> bool:
    """Whether the latest run is closed: completed with every proposal decided, or ended."""
    run = current_review_run(view, phase_id)
    if run is None:
        return True
    if run_ended(view, run):
        return True
    if pending_review_relations(view, phase_id) or proposal_status(view, phase_id)[0]:
        return False
    if any(
        s.undecided
        and s.proposal.phase_id == phase_id
        and s.proposal.source_turn_id == "automatic_phase_review"
        for s in view.findings().values()
    ):
        return False
    if any(row.entry.type == "review_annex" and row.entry.run_id == run.id for row in view.current):
        return True
    if run.source_hash is not None or pending_in_focus(view, directory, phase_id, reference):
        return False
    if run.items_only_complete_at_start:
        return True
    return any(
        row.entry.seq > run.seq
        and getattr(row.entry, "phase_id", None) == phase_id
        and row.entry.type in {"item_proposed", "item_reviewed", "review_question"}
        for row in view.current
    )


def relation_citations(view, phase_id: str, item_ids, finding_ids) -> tuple[Citation, ...]:
    """Every citation a relation rests on: its cited items' and findings' evidence."""
    findings = view.findings()
    items = tuple(
        citation
        for row in view.current
        if not row.retracted
        and isinstance(row.entry, (ItemProposed, ItemReviewed))
        and row.entry.phase_id == phase_id
        and row.entry.item_id in item_ids
        for citation in row.entry.citations
    )
    return items + tuple(
        citation
        for fid in finding_ids
        if fid in findings
        for citation in findings[fid].citation_entry.citations
    )


def item_proposal_in_focus(view, directory: Path, phase_id: str, reference, proposal) -> bool:
    """Item proposals use the top-level focus: the item and its citations must be inside it."""
    focus = focus_for_run(view, phase_id, reference)
    item = next(i for i in get_phase(phase_id).items if i.id == proposal.item_id)
    return item_in_focus(item, focus) and within_focus(directory, focus, tuple(proposal.citations))


def require_open_run(view, directory: Path, phase_id: str, reference) -> None:
    """Assistant proposals exist only during an automatic phase review.

    A completed run stays open for decisions until a newer run starts, so it still counts;
    a run the auditor ended does not, and neither does a phase with no run at all.
    """
    run = current_review_run(view, phase_id)
    if run is None or run_ended(view, run):
        raise ValueError("no review run is open for this phase")
    run_data(view, phase_id, reference)  # a run that lost its focus fails closed first


def review_run_open(view, directory: Path, phase_id: str, reference) -> bool:
    """A reference may be loaded or replaced only when no review run is open for the phase."""
    return not review_run_completed(view, directory, phase_id, reference)


def item_in_focus(item: Item, focus: Mapping[str, Any] | None) -> bool:
    """Items answerable only from evidence outside the focus are not proposed."""
    if not focus or not item.evidence:
        return True
    return any(reference.key in focus["evidence"] for reference in item.evidence)


def pending_in_focus(view, directory: Path, phase_id: str, reference) -> tuple[str, ...]:
    """Pending items the run may propose; the rest stay pending in the outside-focus annex."""
    pending = review_pending_items(view, directory, phase_id)
    focus = focus_for_run(view, phase_id, reference)
    if not focus:
        return pending
    items = {item.id: item for item in get_phase(phase_id).items}
    return tuple(item_id for item_id in pending if item_in_focus(items[item_id], focus))


def pending_outside_focus(view, directory: Path, phase_id: str, reference) -> tuple[str, ...]:
    kept = set(pending_in_focus(view, directory, phase_id, reference))
    return tuple(
        item_id
        for item_id in review_pending_items(view, directory, phase_id)
        if item_id not in kept
    )


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, child in value.items():
            yield from _strings(key)
            yield from _strings(child)
    elif isinstance(value, list | tuple):
        for child in value:
            yield from _strings(child)


def _resources(data: Mapping[str, Any]) -> set[str]:
    found: set[str] = set()
    for focus in (data.get("review_focus"), *(c.get("review_focus") for c in data["controls"])):
        if focus:
            found.update(focus.get("resources", ()))
    return found


def missing_resources(directory: Path, data: Mapping[str, Any], snapshot_view) -> tuple[str, ...]:
    """Resource ids named in the reference but absent from the current full snapshot (a warning)."""
    wanted = _resources(data)
    if not wanted:
        return ()
    seen: set[str] = set()
    for entry, _ in (snapshot_view or {}).values():
        seen.update(_strings(entry.data))
    return tuple(sorted(wanted - seen))


def outside_focus(
    focus: Mapping[str, Any] | None, citations: tuple[Citation, ...]
) -> tuple[str, ...]:
    """Evidence types named by citations that the focus does not list, sorted; none if no focus."""
    if not focus:
        return ()
    return tuple(
        sorted(
            {
                citation.key
                for citation in citations
                if isinstance(citation, SnapshotCitation) and citation.key not in focus["evidence"]
            }
        )
    )


def within_focus(
    directory: Path, focus: Mapping[str, Any] | None, citations: tuple[Citation, ...]
) -> bool:
    """Every citation must be inside the focus type and, when resources are given, mention one."""
    if not focus:
        return True
    resources = set(focus.get("resources", ()))
    for citation in citations:
        if not isinstance(citation, SnapshotCitation):
            return False
        if citation.key not in focus["evidence"]:
            return False
        if resources:
            entry = read_snapshot_entry(directory, citation)
            if entry is None or not resources.intersection(_strings(entry.data)):
                return False
    return True
