"""Item 9.4: retention of trail destinations, from saved retention settings only.

Reuses the item 7.10 readers: a trail bucket's whole-bucket lifecycle expiry and a log group's
retention. Adds no other source of retention. A flow log is linked only when its destination is
a CloudWatch log group of the audited account; its retention is then the 7.10 retention of that
group. S3 and other-account flow log destinations stay a declared limit. A trail is proposed
(low) only when its single destination is an in-account bucket or log group whose saved
retention is under 90 days, and item 7.10 does not already propose that same destination.
"""

import re
from collections import Counter
from dataclasses import dataclass

from drystone.audit.log_retention_archive import ACTION, LOG_GROUPS, log_group_name
from drystone.audit.store_settings_archive import BUCKETS
from drystone.facts import log_trails as trails
from drystone.facts import retention_expiry as retention
from drystone.project.snapshots import RegionalCaptureEvidence

ITEM = "9.4"
CATEGORY = "trail_retention_short"
THRESHOLD_DAYS = 90
FLOW_LOGS = "ec2/flow_logs"
LIFECYCLE_ACTION = "s3:GetLifecycleConfiguration"
READABLE = ("collected", "collected_empty")
GLOBAL = "global"
_LOG_GROUP_ARN = re.compile(
    r"arn:[a-z-]+:logs:([a-z0-9-]+):[0-9]{12}:log-group:([A-Za-z0-9._/#-]{1,512})(?::\*)?"
)


@dataclass(frozen=True)
class Destination:
    kind: str  # bucket | log_group | outside | unknown
    days: int | str | None  # whole days, "never", or None when not readable
    sources: tuple[RegionalCaptureEvidence, ...] = ()


@dataclass(frozen=True)
class TrailRetention:
    trail: trails.Trail
    destinations: tuple[Destination, ...]
    recorded: bool = False  # item 7.10 already proposes this destination

    @property
    def proposal(self) -> bool:
        if self.recorded or len(self.destinations) != 1:
            return False
        only = self.destinations[0]
        return (
            only.kind in ("bucket", "log_group")
            and isinstance(only.days, int)
            and only.days < THRESHOLD_DAYS
        )


@dataclass(frozen=True)
class FlowLink:
    region: str
    group: str
    destination: Destination
    sources: tuple[RegionalCaptureEvidence, ...] = ()


@dataclass(frozen=True)
class FlowLogs:
    count: int
    types: tuple[tuple[str, int], ...]
    linked: tuple[FlowLink, ...] = ()


@dataclass(frozen=True)
class TrailRetentionReview:
    rows: tuple[TrailRetention, ...]
    flow_logs: FlowLogs
    gaps: tuple[tuple[str, str, str], ...]
    complete: bool

    def proposals(self) -> tuple[TrailRetention, ...]:
        """Provable short retention only, on complete trail evidence."""
        if not self.complete:
            return ()
        return tuple(row for row in self.rows if row.proposal)


def _bucket_days(value, rules):
    if value.code == "no_lifecycle":
        return "never"
    if value.code != "whole_current":
        return None
    days = []
    for rule in rules:
        codes = {item.code for item in rule.values}
        if "rule_enabled" not in codes or "whole_bucket" not in codes:
            continue
        if "expiry_date" in codes:
            return None
        if "expiry_days" in codes:
            days.append(next(item.amount for item in rule.values if item.code == "expiry_days"))
    return min(days) if days else None


def _log_days(row):
    value = retention._log_value(row)
    if value.code == "days":
        return value.amount
    return "never" if value.code == "never" else None


def _readable_rows(source, field, action, validate, empty_action):
    if source is None or source.status not in READABLE:
        return {}
    rows, _ = retention._index(source, field, action, validate, empty_action=empty_action)
    return rows


def trail_retention_review(
    review: trails.TrailReview, sources, regions, *, recorded=frozenset()
) -> TrailRetentionReview:
    """Retention per trail destination; `recorded` holds (kind, ...) keys item 7.10 proposes."""
    descriptions: dict[str, dict] = {}
    for (key, _region), source in sorted(sources.items()):
        if key == trails.DESCRIPTIONS:
            for row in trails._rows(source) or []:
                arn = trails.trail_key(row)
                if arn is not None:
                    descriptions.setdefault(arn, row)
    bucket_source = sources.get((BUCKETS, GLOBAL))
    bucket_rows = _readable_rows(
        bucket_source,
        "Bucket",
        LIFECYCLE_ACTION,
        retention._identifier,
        retention._EMPTY_LIST_ACTION[BUCKETS],
    )
    gaps = list(review.gaps)
    rows = []
    unreadable_buckets = False
    for trail in review.trails:
        desc = descriptions.get(trail.arn, {})
        found, keys = [], set()
        bucket_name = desc.get("S3BucketName")
        if trail.destination == "own":
            keys.add(("s3_bucket", bucket_name))
            row = bucket_rows.get(bucket_name)
            if row is None:
                days, used = None, ()
                unreadable_buckets = True
            else:
                value, rules, _ = retention._bucket(row)
                days, used = _bucket_days(value, rules), (bucket_source,)
            found.append(Destination("bucket", days, used))
        elif trail.destination in ("outside", "unknown"):
            found.append(Destination(trail.destination, None))
        if desc.get("CloudWatchLogsLogGroupInAccount") is False:
            found.append(Destination("outside", None))  # saved class only: no group name kept
        arn = desc.get("CloudWatchLogsLogGroupArn")
        if isinstance(arn, str):
            match = _LOG_GROUP_ARN.fullmatch(arn)
            if match is None or not log_group_name(match.group(2)):
                found.append(Destination("unknown", None))
            else:
                region, group = match.groups()
                keys.add(("log_group", region, group))
                source = sources.get((LOG_GROUPS, region))
                if source is None or source.status not in READABLE:
                    gaps.append((LOG_GROUPS, region, getattr(source, "status", "not_collected")))
                rows_by_name = _readable_rows(source, "LogGroupName", ACTION, log_group_name, None)
                row = rows_by_name.get(group)
                days = _log_days(row) if row is not None else None
                found.append(
                    Destination("log_group", days, (source,) if source is not None else ())
                )
        rows.append(TrailRetention(trail, tuple(found), recorded=bool(keys & set(recorded))))
    if unreadable_buckets:
        if bucket_source is None or bucket_source.status not in READABLE:
            status = getattr(bucket_source, "status", "not_collected")
        else:
            status = "unreadable"
        gaps.append((BUCKETS, GLOBAL, status))
    flow_logs, flow_gaps = _flow_logs(sources, regions)
    gaps.extend(flow_gaps)
    return TrailRetentionReview(
        tuple(rows), flow_logs, tuple(dict.fromkeys(gaps)), complete=review.complete
    )


def _flow_logs(sources, regions):
    types: Counter = Counter()
    count, gaps, links = 0, [], {}
    for region in sorted(regions):
        source = sources.get((FLOW_LOGS, region))
        found = trails._rows(source)
        if found is None:
            gaps.append((FLOW_LOGS, region, getattr(source, "status", "not_collected")))
            continue
        count += len(found)
        for row in found:
            types[str(row.get("DestinationType", "unknown"))] += 1
            group = row.get("LogGroupName")
            if isinstance(group, str) and (region, group) not in links:
                links[region, group] = _flow_link(sources, source, region, group, gaps)
    return FlowLogs(count, tuple(sorted(types.items())), tuple(links.values())), gaps


def _flow_link(sources, flow_source, region, group, gaps) -> FlowLink:
    """A flow log to an in-account log group takes that group's 7.10 retention."""
    source = sources.get((LOG_GROUPS, region))
    if source is None or source.status not in READABLE:
        gaps.append((LOG_GROUPS, region, getattr(source, "status", "not_collected")))
    row = _readable_rows(source, "LogGroupName", ACTION, log_group_name, None).get(group)
    days = _log_days(row) if row is not None else None
    used = tuple(s for s in (source,) if s is not None)
    return FlowLink(
        region,
        group,
        Destination("log_group", days, used),
        tuple(s for s in (flow_source, source) if s is not None),
    )
