"""Detection coverage and finding aggregates for phase 9 items 9.6 and 9.7.

Only counts and closed enumerations are saved. Finding titles, descriptions,
resource identifiers, rule and aggregator names, delivery bucket names and topic
ARNs are read by the API but never stored. A failed or malformed page makes the
whole entry an error; partial counts are never stored as collected.

The calls are read-only and listed in `DETECTION_CALLS`. None reads log contents.
"""

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from drystone.collect.aws.topic_subscriptions import _failure_entry
from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.collect.errors import error_message
from drystone.core.evidence import CollectionStatus, EvidenceEntry

GUARDDUTY_STATS_KEY = "guardduty/finding_statistics"
FINDINGS_KEY = "securityhub/finding_summary"
CONFIG_RULES_KEY = "config/rule_compliance"
CONFIG_DELIVERY_KEY = "config/delivery_channels"
CONFIG_AGGREGATORS_KEY = "config/aggregators"
DETECTION_CALLS = frozenset(
    {
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "guardduty:GetFindingsStatistics",
        "securityhub:GetFindings",
        "config:DescribeComplianceByConfigRule",
        "config:DescribeDeliveryChannels",
        "config:DescribeDeliveryChannelStatus",
        "config:DescribeConfigurationAggregators",
    }
)
_NOT_RECORDING = (
    "NoAvailableConfigurationRecorderException",
    "NoSuchConfigurationRecorderException",
)
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
_WORKFLOWS = ("NEW", "NOTIFIED", "RESOLVED", "SUPPRESSED")
_TYPE_CLASSES = (
    "Software and Configuration Checks",
    "TTPs",
    "Effects",
    "Unusual Behaviors",
    "Sensitive Data Identifications",
)
_COMPLIANCE = ("COMPLIANT", "NON_COMPLIANT", "INSUFFICIENT_DATA", "NOT_APPLICABLE")
_DELIVERY = ("SUCCESS", "FAILURE", "NOT_APPLICABLE", "PENDING")
_AGES = ("0-7d", "8-30d", "31-90d", "over-90d")


# Findings are read per account and region; a region above this many pages is an error.
MAX_FINDING_PAGES = 100


class MalformedDetectionResponse(Exception):
    """Raised when a page is not the shape the closed projection expects."""


def _closed(value: Any, allowed: tuple[str, ...], fallback: str = "UNKNOWN") -> str:
    return value if isinstance(value, str) and value in allowed else fallback


def _guard_severity(key: Any) -> str:
    try:
        score = float(key)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW" if score >= 0 else "UNKNOWN"


def _age(created: Any, now: datetime) -> str:
    if not isinstance(created, str):
        return "unknown"
    try:
        when = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return "unknown"
    days = (now - when).days
    if days < 0:
        return "unknown"
    if days <= 7:
        return _AGES[0]
    if days <= 30:
        return _AGES[1]
    if days <= 90:
        return _AGES[2]
    return _AGES[3]


def _type_class(types: Any) -> str:
    if not isinstance(types, list) or not types or not isinstance(types[0], str):
        return "Other"
    head = types[0].split("/", 1)[0]
    return head if head in _TYPE_CLASSES else "Other"


def _guardduty(client: Any, ctx: CollectionContext, region: str) -> dict[str, Any]:
    ids: list[str] = []
    for page in client.get_paginator("list_detectors").paginate():
        for detector_id in page.get("DetectorIds") or []:
            if not isinstance(detector_id, str):
                raise MalformedDetectionResponse("detector id is not a string")
            ids.append(detector_id)
    enabled = [
        detector_id
        for detector_id in ids
        if client.get_detector(DetectorId=detector_id).get("Status") == "ENABLED"
    ]
    counts: Counter[str] = Counter()
    for detector_id in enabled:
        response = client.get_findings_statistics(
            DetectorId=detector_id,
            FindingStatisticTypes=["COUNT_BY_SEVERITY"],
            FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}},
        )
        by_severity = (response.get("FindingStatistics") or {}).get("CountBySeverity") or {}
        if not isinstance(by_severity, Mapping):
            raise MalformedDetectionResponse("severity counts are not a mapping")
        for key, count in by_severity.items():
            if type(count) is not int or count < 0:
                raise MalformedDetectionResponse("severity count is not a count")
            counts[_guard_severity(key)] += count
    order = (*_SEVERITIES, "UNKNOWN")
    return {
        "enabled_detectors": len(enabled),
        "by_severity": [
            {"Severity": label, "Count": counts[label]} for label in order if counts[label]
        ],
    }


def _findings(client: Any, ctx: CollectionContext, region: str) -> dict[str, Any]:
    counts: Counter[tuple[str, str, str, str]] = Counter()
    token: str | None = None
    seen_tokens: set[str] = set()
    pages = 0
    # Security Hub may return other accounts and regions (delegated administrator, region
    # aggregator): the filters keep only this account and this region.
    scope = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "AwsAccountId": [{"Value": ctx.account_id, "Comparison": "EQUALS"}],
        "Region": [{"Value": region, "Comparison": "EQUALS"}],
    }
    while True:
        kwargs: dict[str, Any] = {"Filters": scope, "MaxResults": 100}
        if token is not None:
            kwargs["NextToken"] = token
        page = client.get_findings(**kwargs)
        findings = page.get("Findings")
        if not isinstance(findings, list):
            raise MalformedDetectionResponse("findings page is not a list")
        for finding in findings:
            if not isinstance(finding, Mapping):
                raise MalformedDetectionResponse("finding is not a mapping")
            severity = finding.get("Severity")
            workflow = finding.get("Workflow")
            label = _closed(
                severity.get("Label") if isinstance(severity, Mapping) else None, _SEVERITIES
            )
            status = _closed(
                workflow.get("Status") if isinstance(workflow, Mapping) else None, _WORKFLOWS
            )
            counts[
                label,
                status,
                _type_class(finding.get("Types")),
                _age(finding.get("CreatedAt"), ctx.clock()),
            ] += 1
        pages += 1
        token = page.get("NextToken")
        if not token:
            break
        if token in seen_tokens:
            raise MalformedDetectionResponse("repeated page token")
        if pages >= MAX_FINDING_PAGES:
            raise MalformedDetectionResponse("finding pages beyond the cap; counts incomplete")
        seen_tokens.add(token)
    rows = [
        {"Severity": sev, "Workflow": wf, "Type": typ, "Age": age, "Count": count}
        for (sev, wf, typ, age), count in sorted(counts.items())
    ]
    return {"rows": rows}


def _items(page: Any, result_key: str) -> list[Any]:
    items = page.get(result_key)
    if not isinstance(items, list):
        raise MalformedDetectionResponse(f"{result_key} is not a list")
    return items


def _config_rules(client: Any, ctx: CollectionContext, region: str) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    token: str | None = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = client.describe_compliance_by_config_rule(**kwargs)
        for row in _items(page, "ComplianceByConfigRules"):
            if not isinstance(row, Mapping):
                raise MalformedDetectionResponse("rule row is not a mapping")
            compliance = row.get("Compliance")
            kind = compliance.get("ComplianceType") if isinstance(compliance, Mapping) else None
            counts[_closed(kind, _COMPLIANCE, "OTHER")] += 1
        token = page.get("NextToken")
        if not token:
            break
    return {
        "by_type": [
            {"ComplianceType": kind, "Count": counts[kind]}
            for kind in (*_COMPLIANCE, "OTHER")
            if counts[kind]
        ]
    }


def _delivery(client: Any, ctx: CollectionContext, region: str) -> dict[str, Any]:
    channels = client.describe_delivery_channels().get("DeliveryChannels")
    statuses = client.describe_delivery_channel_status().get("DeliveryChannelsStatus")
    if not isinstance(channels, list) or not isinstance(statuses, list):
        raise MalformedDetectionResponse("delivery channels are not lists")
    last: dict[str, Any] = {}
    for status in statuses:
        if not isinstance(status, Mapping):
            raise MalformedDetectionResponse("delivery status is not a mapping")
        info = status.get("configSnapshotDeliveryInfo")
        last[status.get("name")] = info.get("lastStatus") if isinstance(info, Mapping) else None
    rows = []
    for channel in channels:
        if not isinstance(channel, Mapping):
            raise MalformedDetectionResponse("delivery channel is not a mapping")
        bucket = channel.get("s3BucketName")
        rows.append(
            {
                "HasBucket": isinstance(bucket, str) and bool(bucket),
                "LastStatus": _closed(last.get(channel.get("name")), _DELIVERY),
            }
        )
    return {"channels": rows}


def _aggregators(client: Any, ctx: CollectionContext, region: str) -> dict[str, Any]:
    found: list[Any] = []
    token: str | None = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = client.describe_configuration_aggregators(**kwargs)
        found.extend(_items(page, "ConfigurationAggregators"))
        token = page.get("NextToken")
        if not token:
            break
    rows = []
    for row in found:
        if not isinstance(row, Mapping):
            raise MalformedDetectionResponse("aggregator is not a mapping")
        sources = row.get("AccountAggregationSources")
        all_regions = any(
            isinstance(source, Mapping) and source.get("AllAwsRegions") is True
            for source in (sources if isinstance(sources, list) else [])
        )
        rows.append(
            {
                "AllAwsRegions": all_regions,
                "Organization": isinstance(row.get("OrganizationAggregationSource"), Mapping),
            }
        )
    return {"aggregators": rows}


_HUB_NOT_SUBSCRIBED = re.compile(r"not subscribed|not enabled", re.IGNORECASE)


def _service_disabled(service: str, exc: Exception) -> tuple[str, ...]:
    """Codes that mean the service is off in this region, so retrying will not help."""
    if service == "config":
        return _NOT_RECORDING
    if service == "securityhub" and _HUB_NOT_SUBSCRIBED.search(error_message(exc)):
        return ("InvalidAccessException",)
    return ()


class DetectionFindingsCollector(Collector):
    service = "detection_findings"
    scope = "regional"
    produces = {
        GUARDDUTY_STATS_KEY: (
            "guardduty:ListDetectors",
            "guardduty:GetDetector",
            "guardduty:GetFindingsStatistics",
        ),
        FINDINGS_KEY: ("securityhub:GetFindings",),
        CONFIG_RULES_KEY: ("config:DescribeComplianceByConfigRule",),
        CONFIG_DELIVERY_KEY: (
            "config:DescribeDeliveryChannels",
            "config:DescribeDeliveryChannelStatus",
        ),
        CONFIG_AGGREGATORS_KEY: ("config:DescribeConfigurationAggregators",),
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            for key, service, read in (
                (GUARDDUTY_STATS_KEY, "guardduty", _guardduty),
                (FINDINGS_KEY, "securityhub", _findings),
                (CONFIG_RULES_KEY, "config", _config_rules),
                (CONFIG_DELIVERY_KEY, "config", _delivery),
                (CONFIG_AGGREGATORS_KEY, "config", _aggregators),
            ):
                try:
                    data = read(ctx.client(service, region), ctx, region)
                except Exception as exc:  # noqa: BLE001 - never store a partial count
                    yield _failure_entry(
                        ctx,
                        key=key,
                        region=region,
                        api_calls=self.produces[key],
                        exc=exc,
                        service_disabled=_service_disabled(service, exc),
                    )
                    continue
                yield _build_entry(
                    ctx,
                    key=key,
                    region=region,
                    status=CollectionStatus.collected,
                    data=data,
                    api_calls=self.produces[key],
                )
