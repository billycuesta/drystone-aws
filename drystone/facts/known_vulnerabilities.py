"""Item 6.8: open Inspector findings ranked by internet exposure and severity."""

import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.collect.aws.inspector_findings import SEVERITIES
from drystone.facts import api_exposure as apis
from drystone.facts import load_balancer_exposure as balancers
from drystone.facts.exposure import ADDRESSES, INSTANCES, ITEM_FACTS, SOURCE_KEYS, exposure_fact
from drystone.facts.network_paths import network_path
from drystone.facts.network_paths.endpoints import (
    ACLS,
    ENIS,
    GROUPS,
    IGWS,
    ROUTES,
    SUBNETS,
    arn_parts,
    records,
    text,
)
from drystone.facts.scan_coverage import RegionCoverage, scan_coverage
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.known_vulnerabilities:known_vulnerabilities"
CATEGORY = "open_vulnerabilities"
RANK = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNTRIAGED")
EXPOSED = "exposed"
NOT_SHOWN = "not_shown"
UNKNOWN = "unknown"
EC2_INSTANCE_TYPE = "AWS_EC2_INSTANCE"
LAMBDA_FUNCTION_TYPE = "AWS_LAMBDA_FUNCTION"
_EC2_FACT = ITEM_FACTS["2.4"]
_EC2_KEYS = SOURCE_KEYS[_EC2_FACT]
_EC2_CORE = {ENIS, GROUPS, ACLS, SUBNETS, ROUTES, IGWS, ADDRESSES, *balancers.BALANCER_KEYS}
EXPOSURE_SOURCE_KEYS = {EC2_INSTANCE_TYPE: _EC2_KEYS, LAMBDA_FUNCTION_TYPE: (apis.URLS,)}
EXPOSURE_INVENTORY_KEYS = frozenset((INSTANCES, ADDRESSES))
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}")


@dataclass(frozen=True)
class ExposureState:
    """Internet-exposure state for one finding resource plus citation refs."""

    state: str
    refs: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class VulnerabilityRow:
    source: RegionalCaptureEvidence
    region: str
    resource_type: str
    resource_id: str
    severity: str
    package: str | None
    vulnerability_id: str | None
    exposure: str = UNKNOWN
    exposure_refs: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True)
class VulnerabilityLimit:
    region: str
    reason: str
    sources: tuple[RegionalCaptureEvidence, ...]


@dataclass(frozen=True)
class RegionVulnerabilities:
    source: RegionalCaptureEvidence
    coverage: RegionCoverage | None
    rows: tuple[VulnerabilityRow, ...]
    limits: tuple[VulnerabilityLimit, ...]


def _identifier(value):
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None


def _validated(row):
    """Return the row when every retained field is present and well typed."""
    if not isinstance(row, Mapping):
        return None
    severity = row.get("severity")
    if not isinstance(severity, str) or severity not in SEVERITIES:
        return None
    if not _identifier(row.get("resource_type")) or not _identifier(row.get("resource_id")):
        return None
    for field in ("region", "package", "vulnerability_id"):
        value = row.get(field)
        if value is not None and not _identifier(value):
            return None
    return row


def _rows(source):
    data = source.entry.data if source.entry is not None else None
    rows = data.get("rows") if isinstance(data, Mapping) else None
    if not isinstance(rows, (tuple, list)):
        return None
    validated = []
    for row in rows:
        fields = _validated(row)
        if fields is None:
            return None
        validated.append(fields)
    return validated


def _function_arn(value, name, region, account_id, partition):
    parts = arn_parts(value)
    base = f"function:{name}"
    return (
        text(value).startswith(f"arn:{partition}:")
        and parts is not None
        and parts[:3] == ("lambda", region, account_id)
        and (parts[3] == base or parts[3].startswith(f"{base}:"))
    )


def _lambda_states(view, region, identifiers, *, account_id, partition):
    functions = defaultdict(list)
    for function in apis.listing(view, region, apis.URLS) or ():
        if name := text(function.get("FunctionName")):
            functions[name].append(function)
    anonymous = {
        v["resource"]
        for row in apis.unauthenticated_apis(view, regions=(region,))["rows"]
        if (v := row["values"])["surface"] == "lambda"
        and v["status"] == "unauthenticated"
        and v["url"]
        and _function_arn(v["target"], v["resource"], region, account_id, partition)
    }
    refs = ((apis.URLS, region),)
    for identifier in identifiers:
        name = identifier.split(":")[6] if identifier.count(":") >= 6 else identifier
        matches = functions.get(name, ())
        state = UNKNOWN
        if identifier == name or _function_arn(identifier, name, region, account_id, partition):
            if name in anonymous:
                state = EXPOSED
            elif (
                len(matches) == 1
                and matches[0].get("UrlsStatus") == "collected"
                and (
                    (urls := records(matches[0].get("Urls"))) is not None
                    and all(
                        url.get("AuthType") == "AWS_IAM"
                        and text(url.get("FunctionUrl"))
                        and _function_arn(
                            url.get("FunctionArn"), name, region, account_id, partition
                        )
                        for url in urls
                    )
                )
            ):
                state = NOT_SHOWN
        yield identifier, state, refs


def _balancer_targets(rows, instances_by_eni):
    """Attribute phase 2's proven listener/backend paths to instance attachments."""
    exposed = defaultdict(set)
    gap = False
    for row in rows:
        if row["kind"] != "load_balancer":
            continue
        values = row["values"]
        if values["public"] is False:
            continue
        gap |= values["public"] is None or not values["listeners_known"]
        for listener in values["listeners"]:
            gap |= listener["verdict"] == "unknown" or listener["target_gap"]
            front = {
                (path["destination"], path["protocol"])
                for path in listener["paths"]
                if path["verdict"] == "reachable"
            }
            for target in listener["targets"]:
                if not target["effective"]:
                    continue
                for path in target["paths"]:
                    if (path["source"], path["protocol"]) in front and path[
                        "verdict"
                    ] == "reachable":
                        if instance := instances_by_eni.get(path["destination"]):
                            exposed[instance].update((*listener["refs"], *target["refs"]))
    return exposed, gap


def _ec2_states(view, region, identifiers):
    try:
        return tuple(_evaluate_ec2(view, region, identifiers))
    except (AttributeError, KeyError, TypeError, ValueError):
        # Legacy malformed nested topology must not be interpreted as a negative.
        refs = tuple(ref for ref in view if ref[0] in _EC2_CORE)
        return tuple((identifier, UNKNOWN, refs) for identifier in identifiers)


def _evaluate_ec2(view, region, identifiers):
    fact = exposure_fact(_EC2_FACT, view, regions=(region,))
    computed = {
        row["values"]["resource"]: row
        for row in fact["rows"]
        if row["kind"] == "resource" and row["values"]["resource_kind"] == "compute"
    }
    enis = apis.listing(view, region, ENIS) or ()
    by_eni, by_instance = {}, defaultdict(set)
    for eni in enis:
        name = text(eni.get("NetworkInterfaceId"))
        attachment = eni.get("Attachment", {})
        if (
            name
            and isinstance(attachment, Mapping)
            and (instance := text(attachment.get("InstanceId")))
        ):
            by_eni[name] = instance
            by_instance[instance].add(name)
    targets, balancer_gap = _balancer_targets(fact["rows"], by_eni)
    (coverage,) = fact["coverage"]
    missing = coverage["values"]["unknown"]
    required_refs = {ref for ref in coverage["evidence_keys"] if ref[0] in _EC2_CORE}
    # A quiet ENI alone cannot rule out a public path. Require the core regional
    # evidence, both LB listings and a negative verdict for every attached ENI.
    complete = not (_EC2_CORE.intersection(missing) or balancer_gap) and all(
        isinstance(eni.get("Attachment", {}), Mapping) for eni in enis
    )
    entries = tuple(entry for entry, _ in view.values())
    for identifier in identifiers:
        direct = computed.get(identifier)
        if direct and direct["values"]["exposure"] == "effective" and identifier in by_instance:
            yield identifier, EXPOSED, direct["evidence_keys"]
        elif identifier in targets:
            yield identifier, EXPOSED, targets[identifier]
        else:
            details = direct["values"]["interfaces"] if direct else ()
            evaluated = {detail["interface"]: detail["verdict"] for detail in details}
            paths = (
                [
                    network_path(entries, "internet", name)
                    for name in sorted(by_instance[identifier] - evaluated.keys())
                ]
                if complete
                else []
            )
            closed = (
                complete
                and bool(by_instance[identifier])
                and all(verdict == "unreachable" for verdict in evaluated.values())
                and all(path["verdict"] == "unreachable" for path in paths)
            )
            # Inventory and optional topology are cited only if an actual observation
            # or evaluated path used them, not because they happen to be present.
            used = required_refs.union(direct["evidence_keys"] if direct else ())
            for path in paths:
                used.update((ref["key"], ref["region"]) for ref in path["evidence_keys"])
            yield identifier, NOT_SHOWN if closed else UNKNOWN, used


def exposure_scope(sources, *, region=None):
    """Index just the resources for which the phase 2 joins are supported."""
    scope = defaultdict(set)
    for source in sources:
        if region not in (None, source.region) or source.status != "collected":
            continue
        for row in _rows(source) or ():
            if row["resource_type"] in EXPOSURE_SOURCE_KEYS:
                scope[row.get("region") or source.region, row["resource_type"]].add(
                    row["resource_id"]
                )
    return scope


def internet_exposure(view, scope, *, account_id, partition):
    """Derive finding annotations without modifying the saved Inspector payload."""
    states = {}
    for (region, resource_type), identifiers in scope.items():
        regional = {
            (key, region): view[key, region]
            for key in EXPOSURE_SOURCE_KEYS[resource_type]
            if (key, region) in view
        }
        inferred = (
            _ec2_states(regional, region, identifiers)
            if resource_type == EC2_INSTANCE_TYPE
            else _lambda_states(
                regional, region, identifiers, account_id=account_id, partition=partition
            )
        )
        for identifier, state, refs in inferred:
            origins = tuple(
                (regional[ref][1], *ref) for ref in sorted(set(refs)) if ref in regional
            )
            states[region, resource_type, identifier] = ExposureState(state, origins)
    return states


def vulnerability_order(item):
    return (
        item.exposure != EXPOSED,
        RANK.index(item.severity),
        item.region,
        item.resource_type,
        item.resource_id,
        item.package or "",
        item.vulnerability_id or "",
    )


def _ranked(source, rows, exposure):
    ranked = []
    for row in rows:
        region = row.get("region") or source.region
        state = (exposure or {}).get((region, row["resource_type"], row["resource_id"]))
        ranked.append(
            VulnerabilityRow(
                source=source,
                region=region,
                resource_type=row["resource_type"],
                resource_id=row["resource_id"],
                severity=row["severity"],
                package=row.get("package"),
                vulnerability_id=row.get("vulnerability_id"),
                exposure=state.state if state else UNKNOWN,
                exposure_refs=state.refs if state else (),
            )
        )
    return tuple(sorted(ranked, key=vulnerability_order))


def _region(source, record, exposure):
    account = record.account if record is not None else None
    sources = tuple(
        candidate
        for candidate in (source, record.source if record is not None else None, account)
        if candidate is not None and candidate.snapshot and candidate.entry is not None
    )
    if source.status != "collected" or source.entry is None:
        reason = "missing" if source.status == "not_collected" else "failed"
        return RegionVulnerabilities(
            source, record, (), (VulnerabilityLimit(source.region, reason, sources),)
        )
    rows = _rows(source)
    if rows is None:
        return RegionVulnerabilities(
            source, record, (), (VulnerabilityLimit(source.region, "failed", sources),)
        )
    if record is None:
        return RegionVulnerabilities(
            source,
            None,
            _ranked(source, rows, exposure),
            (VulnerabilityLimit(source.region, "coverage_missing", sources),),
        )
    if record.gap:
        return RegionVulnerabilities(
            source,
            record,
            _ranked(source, rows, exposure),
            (VulnerabilityLimit(source.region, f"coverage_{record.gap}", sources),),
        )
    if record.state == "DISABLED":
        return RegionVulnerabilities(
            source,
            record,
            _ranked(source, rows, exposure),
            (VulnerabilityLimit(source.region, "scanning_disabled", sources),),
        )
    activities = {entry.activity for entry in record.types}
    if activities and activities <= {"active", "conflicting"}:
        limits = ()
    elif activities & {"active", "conflicting"}:
        limits = (VulnerabilityLimit(source.region, "partial", sources),)
    elif activities and activities <= {"not_scanned", "inactive"}:
        limits = (VulnerabilityLimit(source.region, "scanning_inactive", sources),)
    else:
        limits = (VulnerabilityLimit(source.region, "coverage_unverified", sources),)
    return RegionVulnerabilities(source, record, _ranked(source, rows, exposure), limits)


def known_vulnerabilities(
    sources, coverage_sources, accounts, *, account_id, region=None, exposure=None
):
    """Yield ranked open findings per region; never read a gap as a clean result."""
    coverages = {
        record.source.region: record
        for record in scan_coverage(
            coverage_sources, accounts, account_id=account_id, region=region
        )
    }
    for source in sources:
        if region not in (None, source.region):
            continue
        yield _region(source, coverages.get(source.region), exposure)
