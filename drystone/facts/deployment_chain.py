"""Item 6.10: observations from saved pipeline and build project settings."""

from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.deployment_chain_archive import (
    ACTIONS,
    PIPELINES,
    source_value,
    valid_name,
)
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.deployment_chain:deployment_chain"
_SEQUENCE = (list, tuple)


@dataclass(frozen=True)
class DeploymentRow:
    source: RegionalCaptureEvidence
    key: str
    name: str
    enabled: bool | None
    sources: tuple[str | None, ...]

    @property
    def complete(self):
        return self.enabled is not None and bool(self.sources) and None not in self.sources


@dataclass(frozen=True)
class Coverage:
    source: RegionalCaptureEvidence
    key: str
    status: str

    @property
    def gap(self):
        return self.status not in ("collected", "collected_empty")


def _read(key, source):
    if source.status != "collected":
        return (), source.status
    entry = source.entry
    if entry is None or entry.api_calls != ACTIONS[key] or not isinstance(entry.data, _SEQUENCE):
        return (), "malformed"
    if not entry.data:
        return (), "collected_empty"
    indexed = {}
    for row in entry.data:
        if not isinstance(row, Mapping) or not valid_name(key, name := row.get("name")):
            return (), "malformed"
        if name in indexed:
            return (), "malformed"
        enabled = row.get("manualApproval" if key == PIPELINES else "privilegedMode")
        sources = row.get("sources")
        values = (
            tuple(
                source_value(key, item) if isinstance(item, Mapping) else None for item in sources
            )
            if isinstance(sources, _SEQUENCE) and sources
            else (None,)
        )
        indexed[name] = DeploymentRow(
            source, key, name, enabled if type(enabled) is bool else None, values
        )
    rows = tuple(indexed[name] for name in sorted(indexed))
    return rows, "collected" if all(row.complete for row in rows) else "partial"


def deployment_chain(groups, *, resources=None):
    """Apply exact name filters to observations without hiding regional evidence gaps."""
    selected = None if resources is None else frozenset(resources)
    observed, coverage = [], []
    for key, sources in groups:
        for source in sources:
            rows, status = _read(key, source)
            coverage.append(Coverage(source, key, status))
            observed.extend(row for row in rows if selected is None or row.name in selected)
    return tuple(observed), tuple(coverage)
