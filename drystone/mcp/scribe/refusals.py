"""Project-scoped item refusal notices and their separate delivery checkpoint."""

import re
from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from pathlib import Path
from typing import TypedDict

from drystone.logbook.models import Finding, ItemReviewed
from drystone.logbook.store import LogbookView
from drystone.phases.models import Phase

from .storage import append_row, open_store, read_rows

STATE = "scribe_state.jsonl"
_DELIVERED = "scribe_refusals_delivered.jsonl"


class ItemRefusal(TypedDict):
    phase_id: str
    item_id: str
    notice: str
    after_seq: int


def item_scope(raw: object) -> tuple[str, str] | None:
    # Do not use extractor-supplied prose as an identifier, even on schema failure.
    if not isinstance(raw, dict) or raw.get("kind") != "item_addressed":
        return None
    phase, item = raw.get("phase_id"), raw.get("item_id")
    if (
        isinstance(phase, str)
        and re.fullmatch(r"phase-[1-9]\d{0,3}", phase, re.ASCII)
        and isinstance(item, str)
        and re.fullmatch(r"[1-9]\d{0,3}\.[1-9]\d{0,3}", item, re.ASCII)
    ):
        return phase, item
    return None


def _batches(project: Path) -> Iterator[tuple[str, list[ItemRefusal]]]:
    with open_store(project, STATE) as stream:
        for row in read_rows(stream):
            if row["status"] == "annotated" and (items := row.get("item_refusals")):
                yield row["turn_id"], items


def unresolved_item_refusals(project: Path, phase: Phase, view: LogbookView) -> dict[str, str]:
    """The latest refusal for each phase item not recorded since the refusal."""
    recorded = {
        entry.item_id: entry.seq
        for entry in view.entries
        if isinstance(entry, (ItemReviewed, Finding)) and entry.phase_id == phase.id
    }
    catalog = {item.id for item in phase.items}
    pending: dict[str, str] = {}
    with suppress(OSError, ValueError):
        for _, items in _batches(project):
            for item in items:
                item_id = item["item_id"]
                if (
                    item["phase_id"] == phase.id
                    and item_id in catalog
                    and recorded.get(item_id, 0) <= item["after_seq"]
                ):
                    pending[item_id] = item["notice"]
    return pending


def claim_refusal_notice(project: Path, render: Callable[[Iterable[str]], str]) -> str | None:
    """Claim the visible batch once, across server processes and restarts."""
    batches = list(_batches(project))
    if not batches:
        return None
    # The worker does not need this lock. Refusals finalized while delivering this
    # batch are left for the next response. Concurrent calls cannot claim it twice.
    with open_store(project, _DELIVERED, write=True) as stream:
        assert stream is not None
        seen = {turn_id for row in read_rows(stream) for turn_id in row["turn_ids"]}
        delivered = []
        notices: dict[tuple[str, str], str] = {}
        for turn_id, items in batches:
            if turn_id not in seen:
                delivered.append(turn_id)
                for item in items:
                    notices[item["phase_id"], item["item_id"]] = item["notice"]
        if not notices:
            return None
        text = render(notices.values())
        append_row(stream, {"turn_ids": delivered})
        return text
