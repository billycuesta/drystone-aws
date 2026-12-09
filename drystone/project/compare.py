"""Compare combined snapshot evidence views without provenance or collection time."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from drystone.core.evidence import EvidenceEntry

Pair = tuple[str, str]
SnapshotView = Mapping[Pair, tuple[EvidenceEntry, str]]


@dataclass(frozen=True)
class SnapshotChange:
    pair: Pair
    status_changed: bool
    data_changed: bool


@dataclass(frozen=True)
class SnapshotComparison:
    added: tuple[Pair, ...]
    removed: tuple[Pair, ...]
    changed: tuple[SnapshotChange, ...]
    unchanged: tuple[Pair, ...]


def _canonical_json(value: Any) -> str:
    """Encode JSON recursively, sorting mapping keys and list members (with multiplicity)."""
    if isinstance(value, Mapping):
        return json.dumps(
            {key: _canonical_json(item) for key, item in value.items()},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
    if isinstance(value, (list, tuple)):
        return json.dumps(sorted(_canonical_json(item) for item in value), separators=(",", ":"))
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _entry_changes(left: EvidenceEntry, right: EvidenceEntry) -> tuple[bool, bool]:
    return (
        left.status != right.status,
        _canonical_json(left.data) != _canonical_json(right.data),
    )


def snapshot_entries_equal(left: EvidenceEntry, right: EvidenceEntry) -> bool:
    """Compare entry status and canonical data, ignoring time and other metadata."""
    return not any(_entry_changes(left, right))


def compare_snapshot_views(previous: SnapshotView, current: SnapshotView) -> SnapshotComparison:
    """Classify every key/region pair in two combined views in sorted order."""
    added = tuple(sorted(current.keys() - previous.keys()))
    removed = tuple(sorted(previous.keys() - current.keys()))
    changed = []
    unchanged = []
    for pair in sorted(previous.keys() & current.keys()):
        old_entry = previous[pair][0]
        new_entry = current[pair][0]
        status_changed, data_changed = _entry_changes(old_entry, new_entry)
        if status_changed or data_changed:
            changed.append(SnapshotChange(pair, status_changed, data_changed))
        else:
            unchanged.append(pair)
    return SnapshotComparison(added, removed, tuple(changed), tuple(unchanged))
