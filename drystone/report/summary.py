"""Phase summary: the default content of a phase report, built from saved facts only.

Relevance is decided by Drystone from the findings alone. An item is relevant when at least one
of its listed findings is of medium severity or higher, whatever its collection state. Collection
state (not collected, error, access denied) only feeds the limits line. The summary never reads
an item page: the findings come from the logbook (the same rows the findings block uses) and the
collection status from the current snapshot, mapped to items through the phase catalog (as
project/coverage.py does).

The agent may add one item that is not relevant, when it cites data in a comment. That item is
shown and marked. Everything here is deterministic given the logbook, the snapshot and the
added item, so the sidecar can recompute the content hash without the comment.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from drystone.phases.loader import get_item_title
from drystone.phases.models import Phase
from drystone.project.snapshots import current_snapshot

from .blocks import (
    Counter,
    CountersBlock,
    NoteBlock,
    ReportBlock,
    ReportError,
    SummaryFinding,
    SummaryFindingsBlock,
    TitleBlock,
)
from .findings import finding_rows

SHOWN_ITEMS = 8  # fixed by Drystone: never a request argument
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_RELEVANT_FROM = _RANK["medium"]
REMAINING = ""  # section key of the closing section: no item has this id


@dataclass(frozen=True)
class ItemFacts:
    item_id: str
    title: str
    findings: tuple[SummaryFinding, ...]  # sorted by severity, then title
    top: int  # highest severity rank of its findings, -1 when none
    collected: int  # evidence entries of its keys that were collected
    not_collected: int  # evidence entries of its keys not collected or failed


@dataclass(frozen=True)
class Selection:
    shown: tuple[ItemFacts, ...]  # relevant items by severity, the agent-added item last
    added: str | None
    more: int  # relevant items beyond the cap
    without_relevant: int
    not_collected: int  # items with any evidence not collected or failed


def is_relevant(item: ItemFacts) -> bool:
    """Decided by the listed findings alone; collection state only feeds the limits line."""
    return item.top >= _RELEVANT_FROM


def _relevant_by_severity(items: Sequence[ItemFacts]) -> list[ItemFacts]:
    """Relevant items, highest maximum severity first; ties keep the catalog order."""
    return sorted((i for i in items if is_relevant(i)), key=lambda item: -item.top)


def phase_items(
    directory: Path, phase: Phase, language: str, *, include_proposals: bool
) -> tuple[ItemFacts, ...]:
    """Facts for every item of the phase, in catalog order; reads no item page."""
    try:
        view = read_logbook(directory)
        snapshot = current_snapshot(directory) or {}
    except (OSError, ValueError) as exc:
        raise ReportError("the current snapshot could not be read") from exc
    ids = [item.id for item in phase.items]
    rows = finding_rows(view, language, items=ids, include_proposals=include_proposals)
    keys = {item.id: {reference.key for reference in item.evidence} for item in phase.items}
    statuses: dict[str, list[CollectionStatus]] = {}
    for (key, _region), (entry, _snapshot) in snapshot.items():
        statuses.setdefault(key, []).append(entry.status)
    facts = []
    for item in phase.items:
        listed = [row.item for row in rows if row.kind == "finding" and row.item_id == item.id]
        listed.sort(key=lambda f: (-_RANK.get(f.severity, -1), f.title))
        found = [status for key in keys[item.id] for status in statuses.get(key, ())]
        facts.append(
            ItemFacts(
                item_id=item.id,
                title=get_item_title(item.id, language),
                findings=tuple(
                    SummaryFinding(title=f.title, severity=f.severity, status=f.status)
                    for f in listed
                ),
                top=max((_RANK.get(f.severity, -1) for f in listed), default=-1),
                collected=sum(s is CollectionStatus.collected for s in found),
                not_collected=sum(s is not CollectionStatus.collected for s in found),
            )
        )
    return tuple(facts)


def select(items: Sequence[ItemFacts], commented: Sequence[str], language: str) -> Selection:
    """Choose the added item from the agent's comments, then lay the summary out."""
    by_id = {item.item_id: item for item in items}
    relevant = _relevant_by_severity(items)
    head = {item.item_id for item in relevant[:SHOWN_ITEMS]}
    extra: list[ItemFacts] = []
    for item_id in commented:
        if item_id in head:
            continue
        if item_id not in by_id or is_relevant(by_id[item_id]):
            raise ReportError(
                engine_text("report.error.not_shown", language, item=str(item_id)[:20])
            )
        extra.append(by_id[item_id])
    if len(extra) > 1:
        raise ReportError(engine_text("report.error.added", language))
    shown_ids = {item.item_id for item in relevant[: SHOWN_ITEMS - len(extra)]}
    for item_id in commented:
        if item_id not in shown_ids and item_id not in {e.item_id for e in extra}:
            raise ReportError(
                engine_text("report.error.not_shown", language, item=str(item_id)[:20])
            )
    return _layout(items, extra)


def layout(items: Sequence[ItemFacts], added: Sequence[str]) -> Selection:
    """The summary for the known added item (at most one), as stored in the sidecar."""
    by_id = {item.item_id: item for item in items}
    return _layout(items, [by_id[item_id] for item_id in added])


def _layout(items: Sequence[ItemFacts], extra: Sequence[ItemFacts]) -> Selection:
    relevant = _relevant_by_severity(items)
    room = SHOWN_ITEMS - len(extra)
    shown_relevant = relevant[:room]
    added_ids = {item.item_id for item in extra}
    without = [item for item in items if not is_relevant(item) and item.item_id not in added_ids]
    return Selection(
        shown=(*shown_relevant, *extra),
        added=extra[0].item_id if extra else None,
        more=len(relevant) - len(shown_relevant),
        without_relevant=len(without),
        not_collected=sum(1 for item in items if item.not_collected),
    )


def summary_sections(selection: Selection, language: str) -> dict[str, list[ReportBlock]]:
    """Blocks per item section, then the closing section; the order is the report order."""
    sections: dict[str, list[ReportBlock]] = {}
    for item in selection.shown:
        content: list[ReportBlock] = [TitleBlock(type="title", text=f"{item.item_id} {item.title}")]
        if item.item_id == selection.added:
            content.append(NoteBlock(type="note", key="agent_added", count=0))
        if item.findings:
            content.append(SummaryFindingsBlock(type="summary_findings", items=item.findings))
        content.append(
            CountersBlock(
                type="counters",
                items=(
                    Counter(key="findings", count=len(item.findings)),
                    Counter(key="evidence_collected", count=item.collected),
                    Counter(key="evidence_not_collected", count=item.not_collected),
                ),
            )
        )
        sections[item.item_id] = content
    closing: list[ReportBlock] = [
        TitleBlock(type="title", text=engine_text("report.summary.remaining", language))
    ]
    if selection.more:
        closing.append(NoteBlock(type="note", key="more_relevant", count=selection.more))
    closing.append(NoteBlock(type="note", key="without_relevant", count=selection.without_relevant))
    closing.append(NoteBlock(type="note", key="not_collected", count=selection.not_collected))
    sections[REMAINING] = closing
    return sections


def flatten(sections: Mapping[str, Sequence[ReportBlock]]) -> tuple[ReportBlock, ...]:
    return tuple(block for content in sections.values() for block in content)
