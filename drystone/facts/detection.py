"""Items 9.6 and 9.7: detection coverage per enabled region and aggregate finding counts.

Reads only the closed projections saved by `drystone.collect.aws.detection_findings`
and the phase 9 presence facts of 1.6. Counts, closed enumerations, GuardDuty feature
names and declared limits are the only values returned. Any saved value outside its
closed set makes that source malformed, which is a declared limit, never a clean result.
"""

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from drystone.facts.data_store_inventory import confirmed_region_scope, enabled_region_coverage
from drystone.facts.security_services import _presence
from drystone.project.snapshots import RegionalCaptureEvidence

COVERAGE_ITEM = "9.6"
FINDINGS_ITEM = "9.7"
GUARD = "guardduty/detectors"
GUARD_STATS = "guardduty/finding_statistics"
HUB = "securityhub/hub"
FINDINGS = "securityhub/finding_summary"
RECORDERS = "config/recorders"
DELIVERY = "config/delivery_channels"
AGGREGATORS = "config/aggregators"
RULES = "config/rule_compliance"
RESOURCE_KEYS = (
    "inventory/ec2_instances",
    "inventory/rds_instances",
    "inventory/lambda_functions",
    "inventory/eks_clusters",
    "inventory/ecs_clusters",
    "inventory/dynamodb_tables",
    "inventory/sqs_queues",
    "inventory/elasticloadbalancingv2_load_balancers",
    "inventory/efs_file_systems",
)
COVERAGE_KEYS = (GUARD, HUB, RECORDERS, DELIVERY, AGGREGATORS)
FINDING_KEYS = (GUARD_STATS, FINDINGS, RULES)
READABLE = ("collected", "collected_empty")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN")
WORKFLOWS = ("NEW", "NOTIFIED", "RESOLVED", "SUPPRESSED", "UNKNOWN")
# An unrecognised workflow status is never read as closed: it counts as open.
OPEN_WORKFLOWS = ("NEW", "NOTIFIED", "UNKNOWN")
TYPE_CLASSES = (
    "Software and Configuration Checks",
    "TTPs",
    "Effects",
    "Unusual Behaviors",
    "Sensitive Data Identifications",
    "Other",
)
AGES = ("0-7d", "8-30d", "31-90d", "over-90d", "unknown")
COMPLIANCE = ("COMPLIANT", "NON_COMPLIANT", "INSUFFICIENT_DATA", "NOT_APPLICABLE", "OTHER")
DELIVERY_STATUSES = ("SUCCESS", "FAILURE", "NOT_APPLICABLE", "PENDING", "UNKNOWN")
_FEATURE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_HIGH = ("CRITICAL", "HIGH")
NOT_ENABLED = "not_enabled"
SERVICES = {"guardduty": "GuardDuty", "securityhub": "Security Hub", "config": "AWS Config"}


@dataclass(frozen=True)
class Coverage:
    region: str
    guard: tuple[str, tuple[str, ...]]
    hub: tuple[str, int]
    recorder: str
    delivery: tuple[str, int]
    aggregators: tuple[int, bool]
    resources: int | None
    limits: tuple[tuple[str, str], ...]
    sources: dict[str, RegionalCaptureEvidence] = field(default_factory=dict)

    def off_services(self):
        """Services verifiably off in this region; only meaningful where resources exist."""
        off = []
        if self.guard[0] == NOT_ENABLED:
            off.append("guardduty")
        if self.hub[0] == NOT_ENABLED:
            off.append("securityhub")
        if self.recorder == NOT_ENABLED:
            off.append("config")
        return tuple(off)


@dataclass(frozen=True)
class Findings:
    region: str
    guard: tuple[int, tuple[tuple[str, int], ...]] | None
    hub_open: tuple[tuple[str, int], ...] | None
    hub_types: tuple[tuple[str, int], ...] | None
    hub_workflows: tuple[tuple[str, int], ...] | None
    hub_ages: tuple[tuple[str, int], ...] | None
    hub_open_high_ages: tuple[tuple[str, int], ...] | None
    rules: tuple[tuple[str, int], ...] | None
    limits: tuple[tuple[str, str], ...]
    sources: dict[str, RegionalCaptureEvidence] = field(default_factory=dict)


@dataclass(frozen=True)
class Review:
    scope: RegionalCaptureEvidence | None
    scope_status: str
    regions: tuple[Any, ...]
    out_of_scope: tuple[str, ...] = ()


def _read(source: RegionalCaptureEvidence | None) -> tuple[Any, str]:
    if source is None or source.status not in READABLE:
        return None, "not_collected" if source is None else source.status
    if source.entry is None:
        return None, "malformed"
    return source.entry.data, "collected"


def _count(value: Any) -> bool:
    return type(value) is int and value >= 0


def _pairs(counter: Counter, order: tuple[str, ...]) -> tuple[tuple[str, int], ...]:
    return tuple((label, counter[label]) for label in order if counter[label])


def _guard_state(data: Any) -> tuple[str, tuple[str, ...]]:
    presence = _presence(data, "guardduty")["status"]
    if presence == "enabled":
        features = {
            feature["Name"]
            for detector in data["detectors"]
            if detector.get("Status") == "ENABLED"
            for feature in detector.get("Features") or []
            if isinstance(feature, Mapping)
            and feature.get("Status") == "ENABLED"
            and isinstance(feature.get("Name"), str)
            and _FEATURE.fullmatch(feature["Name"])
        }
        return "enabled", tuple(sorted(features))
    return ("not_enabled" if presence == "not_enabled" else "unknown"), ()


def _hub_state(data: Any) -> tuple[str, int]:
    presence = _presence(data, "securityhub")["status"]
    if presence != "enabled":
        return ("not_enabled" if presence == "not_enabled" else "unknown"), 0
    ready = sum(
        1
        for row in data.get("enabled_standards") or []
        if isinstance(row, Mapping) and row.get("StandardsStatus") == "READY"
    )
    return "enabled", ready


def _delivery_state(data: Any) -> tuple[str, int] | None:
    rows = data.get("channels") if isinstance(data, Mapping) else None
    if not isinstance(rows, (list, tuple)) or not all(isinstance(row, Mapping) for row in rows):
        return None
    if any(not isinstance(row.get("HasBucket"), bool) for row in rows):
        return None
    statuses = [row.get("LastStatus") for row in rows]
    if any(status not in DELIVERY_STATUSES for status in statuses):
        return None
    if not rows:
        return "not_configured", 0
    if all(status == "SUCCESS" for status in statuses):
        return "delivering", len(rows)
    return ("failing" if "FAILURE" in statuses else "unknown"), len(rows)


def _aggregator_state(data: Any) -> tuple[int, bool] | None:
    rows = data.get("aggregators") if isinstance(data, Mapping) else None
    if not isinstance(rows, (list, tuple)) or not all(isinstance(row, Mapping) for row in rows):
        return None
    return len(rows), any(row.get("AllAwsRegions") is True for row in rows)


def _region_coverage(region: str, sources: dict[str, RegionalCaptureEvidence]) -> Coverage:
    limits: list[tuple[str, str]] = []
    values: dict[str, Any] = {}
    for key in COVERAGE_KEYS:
        data, status = _read(sources.get(key))
        if status != "collected":
            limits.append((key, status))
        values[key] = data if status == "collected" else None

    def recorder():
        data, status = _read(sources.get(RECORDERS))
        if status != "collected":
            return "unknown"
        return _presence(data, "config")["status"] if isinstance(data, Mapping) else "unknown"

    def valued(key, parse, fallback):
        if values[key] is None:
            return fallback
        parsed = parse(values[key])
        if parsed is None:
            limits.append((key, "malformed"))
            values[key] = None
            return fallback
        return parsed

    hub_state = valued(HUB, _hub_state, ("unknown", 0))
    guard_state = valued(GUARD, _guard_state, ("unknown", ()))
    delivery = valued(DELIVERY, _delivery_state, ("unknown", 0))
    aggregators = valued(AGGREGATORS, _aggregator_state, (0, False))
    counts = []
    for key in RESOURCE_KEYS:
        data, status = _read(sources.get(key))
        if status == "collected" and isinstance(data, Mapping) and _count(data.get("count")):
            counts.append(data["count"])
    resources = sum(counts) if counts else None
    recorder_state = recorder()
    if recorder_state == "unknown":
        limits.append(("config/recorders", "unknown"))
    return Coverage(
        region,
        guard_state,
        hub_state,
        recorder_state,
        delivery,
        aggregators,
        resources,
        tuple(dict.fromkeys(limits)),
        dict(sources),
    )


def _rows(data: Any, required: set[str]) -> list[Mapping] | None:
    rows = data.get("rows") if isinstance(data, Mapping) else None
    if not isinstance(rows, (list, tuple)):
        return None
    parsed = []
    for row in rows:
        if not isinstance(row, Mapping) or row.keys() != required:
            return None
        if not _count(row.get("Count")):
            return None
        parsed.append(row)
    return parsed


def _findings_region(region: str, sources: dict[str, RegionalCaptureEvidence]) -> Findings:
    limits: list[tuple[str, str]] = []
    guard = rules = None
    hub_open = hub_types = hub_workflows = hub_ages = hub_open_high = None
    data, status = _read(sources.get(GUARD_STATS))
    if status != "collected":
        limits.append((GUARD_STATS, status))
    elif isinstance(data, Mapping) and _count(data.get("enabled_detectors")):
        by = data.get("by_severity")
        if isinstance(by, (list, tuple)) and all(
            isinstance(row, Mapping)
            and row.get("Severity") in SEVERITIES
            and _count(row.get("Count"))
            for row in by
        ):
            counts = Counter({row["Severity"]: row["Count"] for row in by})
            guard = (data["enabled_detectors"], _pairs(counts, SEVERITIES))
        else:
            limits.append((GUARD_STATS, "malformed"))
    else:
        limits.append((GUARD_STATS, "malformed"))
    data, status = _read(sources.get(FINDINGS))
    if status != "collected":
        limits.append((FINDINGS, status))
    else:
        rows = _rows(data, {"Severity", "Workflow", "Type", "Age", "Count"})
        if rows is None or any(
            row["Severity"] not in SEVERITIES
            or row["Workflow"] not in WORKFLOWS
            or row["Type"] not in TYPE_CLASSES
            or row["Age"] not in AGES
            for row in rows
        ):
            limits.append((FINDINGS, "malformed"))
        else:
            open_rows = [row for row in rows if row["Workflow"] in OPEN_WORKFLOWS]
            hub_open = _pairs(
                sum((Counter({r["Severity"]: r["Count"]}) for r in open_rows), Counter()),
                SEVERITIES,
            )
            hub_types = _pairs(
                sum((Counter({r["Type"]: r["Count"]}) for r in rows), Counter()), TYPE_CLASSES
            )
            hub_workflows = _pairs(
                sum((Counter({r["Workflow"]: r["Count"]}) for r in rows), Counter()), WORKFLOWS
            )
            hub_ages = _pairs(sum((Counter({r["Age"]: r["Count"]}) for r in rows), Counter()), AGES)
            hub_open_high = _pairs(
                sum(
                    (Counter({r["Age"]: r["Count"]}) for r in open_rows if r["Severity"] in _HIGH),
                    Counter(),
                ),
                AGES,
            )
    data, status = _read(sources.get(RULES))
    if status != "collected":
        limits.append((RULES, status))
    else:
        rows = data.get("by_type") if isinstance(data, Mapping) else None
        if isinstance(rows, (list, tuple)) and all(
            isinstance(row, Mapping)
            and row.get("ComplianceType") in COMPLIANCE
            and _count(row.get("Count"))
            for row in rows
        ):
            rules = _pairs(
                Counter({row["ComplianceType"]: row["Count"] for row in rows}), COMPLIANCE
            )
        else:
            limits.append((RULES, "malformed"))
    return Findings(
        region,
        guard,
        hub_open,
        hub_types,
        hub_workflows,
        hub_ages,
        hub_open_high,
        rules,
        tuple(limits),
        dict(sources),
    )


def _by_region(
    sources: dict[tuple[str, str], RegionalCaptureEvidence], keys, region_source, confirmed=None
):
    captured = {region for _, region in sources}
    if confirmed:
        enabled, scope_status, out_of_scope = confirmed_region_scope(region_source, confirmed)
    else:
        enabled, scope_status = enabled_region_coverage(region_source, captured)
        out_of_scope = ()
    regions = sorted(enabled | captured)
    grouped = {
        region: {key: sources[key, region] for key in keys if (key, region) in sources}
        for region in regions
    }
    return region_source, scope_status, grouped, out_of_scope


def detection_coverage(sources, region_source, *, confirmed=None) -> Review:
    """Item 9.6: per enabled region coverage; every missing or invalid source is a limit."""
    scope, scope_status, grouped, out_of_scope = _by_region(
        sources, (*COVERAGE_KEYS, *RESOURCE_KEYS), region_source, confirmed
    )
    return Review(
        scope,
        scope_status,
        tuple(_region_coverage(region, found) for region, found in grouped.items()),
        out_of_scope,
    )


def detection_findings(sources, region_source, *, confirmed=None) -> Review:
    """Item 9.7: aggregate counts of open findings per enabled region; no finding bodies."""
    scope, scope_status, grouped, out_of_scope = _by_region(
        sources, FINDING_KEYS, region_source, confirmed
    )
    return Review(
        scope,
        scope_status,
        tuple(_findings_region(region, found) for region, found in grouped.items()),
        out_of_scope,
    )


__all__ = [
    "COVERAGE_ITEM",
    "FINDINGS_ITEM",
    "Coverage",
    "Findings",
    "Review",
    "SERVICES",
    "detection_coverage",
    "detection_findings",
]
