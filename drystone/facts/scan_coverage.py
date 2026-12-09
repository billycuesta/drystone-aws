"""Item 6.7: Inspector settings are separate from observed scan coverage."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.collect.aws.inspector_coverage import (
    ACCOUNT_STATES,
    GROUP_FIELDS,
    account_settings,
    valid_group,
)
from drystone.facts.workload_inventory import workload_inventory
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.scan_coverage:scan_coverage"
CATEGORY = "scanning_disabled_with_workloads"
EC2 = "AWS_EC2_INSTANCE"
LAMBDA = "AWS_LAMBDA_FUNCTION"
ECR_TYPES = ("AWS_ECR_CONTAINER_IMAGE", "AWS_ECR_REPOSITORY")
REGISTRY_SCANNING = "ecr/registry_scanning_configuration"
_TYPES = {
    EC2: "ec2",
    LAMBDA: "lambda",
    **dict.fromkeys(ECR_TYPES, "ecr"),
    "CODE_REPOSITORY": "codeRepository",
}
_NO_LONGER_ELIGIBLE = {"SCAN_ELIGIBILITY_EXPIRED", "IMAGE_ARCHIVED", "RESOURCE_TERMINATED"}
_INELIGIBLE = _NO_LONGER_ELIGIBLE | {
    "EC2_INSTANCE_STOPPED",
    "RESOURCE_STOPPED",
    "UNSUPPORTED_OS",
    "UNSUPPORTED_RUNTIME",
    "UNSUPPORTED_MEDIA_TYPE",
    "UNSUPPORTED_CODE_ARTIFACTS",
}


@dataclass(frozen=True)
class ScanGroup:
    scan_type: str | None
    code: str | None
    reason: str | None
    count: int

    @property
    def no_longer_eligible(self):
        return self.code == "INACTIVE" and self.reason in _NO_LONGER_ELIGIBLE


@dataclass(frozen=True)
class ScanTypeCoverage:
    resource_type: str
    configured: str | None
    activity: str
    groups: tuple[ScanGroup, ...]


@dataclass(frozen=True)
class RegionCoverage:
    source: RegionalCaptureEvidence
    account: RegionalCaptureEvidence | None
    state: str | None = None
    code_state: str | None = None
    types: tuple[ScanTypeCoverage, ...] = ()
    gap: str | None = None


@dataclass(frozen=True)
class ScanGap:
    region: str
    resource_type: str
    count: int
    sources: tuple[RegionalCaptureEvidence, ...]


@dataclass(frozen=True)
class RegistryRule:
    frequency: str
    filters: tuple[str, ...]


@dataclass(frozen=True)
class RegistryScanning:
    scan_type: str
    rules: tuple[RegistryRule, ...]


def registry_scanning(source: RegionalCaptureEvidence) -> RegistryScanning | None:
    """Report saved configuration only; never use it to infer Inspector coverage."""
    if source.status != "collected" or source.entry is None:
        return None
    data = source.entry.data
    if not isinstance(data, Mapping) or data.get("ScanType") not in ("BASIC", "ENHANCED"):
        return None
    raw_rules = data.get("Rules")
    if not isinstance(raw_rules, (tuple, list)):
        return None
    rules = []
    for rule in raw_rules:
        frequency = rule.get("ScanFrequency") if isinstance(rule, Mapping) else None
        if frequency not in ("MANUAL", "SCAN_ON_PUSH", "CONTINUOUS_SCAN"):
            return None
        raw_filters = rule.get("RepositoryFilters")
        if not isinstance(raw_filters, (tuple, list)):
            return None
        filters = []
        for item in raw_filters:
            pattern = item.get("filter") if isinstance(item, Mapping) else None
            if (
                not isinstance(pattern, str)
                or not 1 <= len(pattern) <= 255
                or item.get("filterType") != "WILDCARD"
            ):
                return None
            filters.append(pattern)
        rules.append(RegistryRule(frequency, tuple(filters)))
    return RegistryScanning(data["ScanType"], tuple(rules))


def _groups(data):
    rows = data.get("rows") if isinstance(data, Mapping) else None
    if not isinstance(rows, (tuple, list)):
        return None
    grouped, seen = defaultdict(list), set()
    for row in rows:
        if not isinstance(row, Mapping):
            return None
        key = tuple(row.get(field) for field in GROUP_FIELDS)
        count = row.get("count")
        if not valid_group(key) or type(count) is not int or count < 1 or key in seen:
            return None
        seen.add(key)
        resource_type, scan_type, code, reason = key
        grouped[resource_type].append(ScanGroup(scan_type, code, reason, count))
    return grouped


def _type_coverage(resource_type, settings, state, groups):
    configured = "DISABLED" if state == "DISABLED" else settings.get(_TYPES.get(resource_type))
    standard = tuple(
        group for group in groups if resource_type != LAMBDA or group.scan_type != "CODE"
    )
    if any(group.code == "ACTIVE" for group in standard):
        activity = "conflicting" if configured == "DISABLED" else "active"
    elif configured in {"DISABLED", "SUSPENDED"}:
        activity = "not_scanned"
    elif standard and all(group.code == "INACTIVE" for group in standard):
        activity = "inactive"
    else:
        activity = "unverified"
    return ScanTypeCoverage(resource_type, configured, activity, tuple(groups))


def scan_coverage(sources, accounts, *, account_id, region=None, resource_type=None):
    """Never interpret incomplete regional data as a zero count or disabled configuration."""
    for source in sources:
        if region not in (None, source.region):
            continue
        account = accounts.get(source.region)
        if source.status != "collected" or source.entry is None:
            yield RegionCoverage(
                source, account, gap="missing" if source.status == "not_collected" else "failed"
            )
            continue
        if (
            account is None
            or account.status != "collected"
            or account.entry is None
            or account.snapshot != source.snapshot
        ):
            yield RegionCoverage(source, account, gap="account_unknown")
            continue
        state, settings = account_settings(account.entry.data, account_id)
        if state is None:
            yield RegionCoverage(source, account, gap="account_unknown")
            continue
        data = source.entry.data
        grouped = _groups(data)
        if grouped is None or (state == "DISABLED" and grouped):
            yield RegionCoverage(source, account, gap="failed")
            continue
        code_state = data.get("code_scanning_status")
        if code_state is not None and (
            not isinstance(code_state, str)
            or code_state not in ACCOUNT_STATES
            or code_state != settings.get("lambdaCode")
        ):
            yield RegionCoverage(source, account, gap="failed")
            continue
        known_types = {
            key for key in _TYPES if key != "CODE_REPOSITORY" or "codeRepository" in settings
        } | grouped.keys()
        types = tuple(
            _type_coverage(key, settings, state, grouped.get(key, ()))
            for key in sorted(known_types)
            if resource_type in (None, key)
        )
        yield RegionCoverage(
            source, account, state, "DISABLED" if state == "DISABLED" else code_state, types
        )


def _image_functions(source):
    data = source.entry.data
    resources = data.get("resources", ()) if isinstance(data, Mapping) else data
    return {
        row.get("FunctionName") or row.get("FunctionArn")
        for row in resources
        if isinstance(row, Mapping)
        and row.get("PackageType") == "Image"
        and isinstance(row.get("FunctionName") or row.get("FunctionArn"), str)
    }


def scan_gaps(regions, inventory, *, account_id, partition):
    """Use 6.1 workloads as eligibility witnesses, not ECS tasks as ECR images."""
    fact = workload_inventory(
        inventory, (), snapshot_dates={}, account_id=account_id, partition=partition
    )
    workloads = defaultdict(dict)
    images = {}
    for row in fact.workloads:
        if not row.resource or row.source.entry is None or row.source.snapshot is None:
            continue
        if row.kind == "lambda":
            if row.source.region not in images:
                images[row.source.region] = _image_functions(row.source)
            if row.resource not in images[row.source.region]:
                workloads[row.source.region, LAMBDA][row.resource] = row.source
        elif row.kind == "ec2" and row.state == "running":
            workloads[row.source.region, EC2][row.resource] = row.source
    for region in regions:
        if region.gap:
            continue
        for row in region.types:
            candidates = workloads.get((region.source.region, row.resource_type))
            if row.activity not in {"not_scanned", "inactive"} or not candidates:
                continue
            # Counts cannot identify which inventory workloads Inspector ruled ineligible.
            # Subtract every known ineligible observation conservatively (even across modalities).
            excluded = sum(group.count for group in row.groups if group.reason in _INELIGIBLE)
            if (count := len(candidates) - excluded) > 0:
                yield ScanGap(
                    region.source.region,
                    row.resource_type,
                    count,
                    (
                        region.source,
                        region.account,
                        next(iter(candidates.values())),
                    ),
                )
