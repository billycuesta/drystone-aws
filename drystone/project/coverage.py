"""Non-collected snapshot coverage and auditor-controlled follow-up proposals."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.phases.loader import get_phase, list_phases
from drystone.phases.models import Phase
from drystone.phases.progress import record_resolution


@dataclass(frozen=True)
class CoverageLine:
    key: str
    region: str
    status: CollectionStatus
    error_code: str | None
    error_message: str | None
    api_actions: tuple[str, ...]
    source_snapshot: str
    affected_points: tuple[str, ...]
    required_points: tuple[str, ...]


@dataclass(frozen=True)
class CoverageSummary:
    lines: tuple[CoverageLine, ...]
    totals: dict[str, int]


def _catalog(phases: Iterable[Phase] | None) -> tuple[Phase, ...]:
    if phases is not None:
        return tuple(phases)
    return tuple(get_phase(info.id) for info in list_phases() if info.available)


def summarize_coverage(
    current_view: Mapping[tuple[str, str], tuple[EvidenceEntry, str]] | None,
    *,
    phases: Iterable[Phase] | None = None,
) -> CoverageSummary:
    """List failed key/regions and their catalog impact, including status totals."""
    catalog = _catalog(phases)
    totals = {
        status.value: 0 for status in CollectionStatus if status is not CollectionStatus.collected
    }
    lines = []
    for (key, region), (entry, snapshot) in sorted((current_view or {}).items()):
        if entry.status is CollectionStatus.collected:
            continue
        totals[entry.status.value] += 1
        affected = [
            item
            for phase in catalog
            for item in phase.items
            if any(reference.key == key for reference in item.evidence)
        ]
        required = tuple(item.id for item in affected if item.required)
        optional = tuple(item.id for item in affected if not item.required)
        lines.append(
            CoverageLine(
                key,
                region,
                entry.status,
                entry.error_code,
                entry.error_message,
                entry.api_calls,
                snapshot,
                required + optional,
                required,
            )
        )
    return CoverageSummary(tuple(lines), totals)


def _reason(line: CoverageLine) -> str:
    details = (
        "; ".join(part for part in (line.error_code, line.error_message) if part)
        or line.status.value
    )
    actions = ", ".join(line.api_actions)
    return (
        f"Snapshot {line.source_snapshot}: {line.key} in {line.region} "
        f"was not collected ({line.status.value}: {details}); "
        f"requires {actions}."
    )


def block_affected_points(
    project_dir: Path,
    coverage_line: CoverageLine,
    point_ids: Iterable[str],
    *,
    phases: Iterable[Phase] | None = None,
) -> tuple[object, ...]:
    """Record each auditor-selected block through the guarded phase operation."""
    catalog = _catalog(phases)
    selected = tuple(point_ids)
    if len(set(selected)) != len(selected):
        raise ValueError("duplicate point ids")
    owners = {
        item.id: phase.id
        for phase in catalog
        for item in phase.items
        if item.id in coverage_line.affected_points
        and any(reference.key == coverage_line.key for reference in item.evidence)
    }
    if any(point_id not in owners for point_id in selected):
        raise ValueError("point is not affected by this coverage line")
    return tuple(
        record_resolution(
            project_dir,
            owners[point_id],
            point_id,
            "blocked",
            reason=_reason(coverage_line),
            origin="auditor",
            phases=catalog,
        )
        for point_id in selected
    )


def propose_client_request(
    coverage_line: CoverageLine,
    point_id: str,
    *,
    members: Iterable[CoverageLine] | None = None,
) -> dict[str, object]:
    """Prepare a non-writing client_request payload for auditor confirmation."""
    group = tuple(members) if members is not None else (coverage_line,)
    if not group or any(line.key != coverage_line.key for line in group):
        raise ValueError("request members must share the coverage key")
    affected = tuple(dict.fromkeys(point for line in group for point in line.affected_points))
    if point_id not in affected:
        raise ValueError("point is not affected by this coverage line")
    regions = ", ".join(dict.fromkeys(line.region for line in group))
    other_points = ", ".join(point for point in affected if point != point_id)
    actions = ", ".join(dict.fromkeys(action for line in group for action in line.api_actions))
    request = (
        f"Please grant read-only permission for {actions}"
        if coverage_line.status is CollectionStatus.access_denied
        else f"Please provide evidence for {coverage_line.key} in {regions}"
    )
    return {
        "schema_version": 1,
        "type": "client_request",
        "question": (
            f"{request}, or provide the missing evidence for {coverage_line.key} in {regions}?"
        ),
        "why": (
            f"{' '.join(_reason(line) for line in group)} "
            f"This evidence is needed to assess point {point_id}."
            + (f" Other affected points: {other_points}." if other_points else "")
        ),
        "priority": (
            "high" if any(point_id in line.required_points for line in group) else "normal"
        ),
        "topic_block": coverage_line.key,
        "origin_id": point_id,
        "unblocks": point_id,
        "answer": "",
        "depends_on": [],
        "citations": [
            {"snapshot": line.source_snapshot, "key": line.key, "region": line.region}
            for line in group
        ],
        "origin": "agent_proposed",
    }
