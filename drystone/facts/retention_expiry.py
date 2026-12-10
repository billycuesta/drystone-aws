"""Item 7.10: observations from saved retention settings, not actual data lifetimes."""

import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date

from drystone.audit.log_retention_archive import ACTION, LOG_GROUPS, log_group_name
from drystone.audit.s3_destination_archive import bucket_region
from drystone.audit.store_settings_archive import BUCKETS, QUEUES, TABLES, TOPICS
from drystone.collect.aws.backup_store_settings import PLANS
from drystone.collect.aws.rds_store_settings import CLUSTER_SETTINGS, INSTANCE_SETTINGS
from drystone.facts.data_store_inventory import BUCKETS as INVENTORY_BUCKETS
from drystone.facts.data_store_inventory import REGIONAL_STORES, REGIONS, data_store_inventory
from drystone.logbook.store import SensitivityDeclaration
from drystone.project.snapshots import RegionalCaptureEvidence

ITEM = "7.10"
CATEGORY = "sensitive_store_retention_gap"
READABLE = ("collected", "collected_empty")
UNKNOWN = "unknown"
SETTINGS = {
    "s3_bucket": (BUCKETS, "Bucket", "s3:GetLifecycleConfiguration"),
    "dynamodb_table": (TABLES, "TableName", "dynamodb:DescribeTimeToLive"),
    "sqs_queue": (QUEUES, "QueueUrl", "sqs:GetQueueAttributes"),
    "sns_topic": (TOPICS, "TopicArn", "sns:GetTopicAttributes"),
    "rds_instance": (INSTANCE_SETTINGS, "DBInstanceIdentifier", "rds:DescribeDBInstances"),
    "rds_cluster": (CLUSTER_SETTINGS, "DBClusterIdentifier", "rds:DescribeDBClusters"),
}
# These settings are fetched per resource only after a successful listing.
_EMPTY_LIST_ACTION = {
    BUCKETS: "s3:ListAllMyBuckets",
    TABLES: "dynamodb:ListTables",
    QUEUES: "sqs:ListQueues",
    TOPICS: "sns:ListTopics",
    PLANS: "backup:ListBackupPlans",
}
SETTINGS_KEYS = (*[key for key, _, _ in SETTINGS.values()], LOG_GROUPS, PLANS)
_INVENTORY_KEYS = {kind: key for key, (kind, _) in REGIONAL_STORES.items()} | {
    "s3_bucket": INVENTORY_BUCKETS,
}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,1023}")
_SEQ = (tuple, list)


@dataclass(frozen=True)
class Value:
    code: str
    amount: int | str | None = None


@dataclass(frozen=True)
class Rule:
    code: str
    index: str
    values: tuple[Value, ...]


@dataclass(frozen=True)
class Row:
    kind: str
    region: str
    resource: str
    value: Value
    sources: tuple[RegionalCaptureEvidence, ...]
    declaration: SensitivityDeclaration | None = None
    rules: tuple[Rule, ...] = ()

    @property
    def proposal(self):
        return (
            self.declaration is not None
            and self.declaration.is_sensitive
            and self.value.code in ("no_lifecycle", "ttl_disabled")
        )


@dataclass(frozen=True)
class Coverage:
    key: str
    source: RegionalCaptureEvidence
    status: str


@dataclass(frozen=True)
class Retention:
    rows: tuple[Row, ...]
    coverage: tuple[Coverage, ...]
    not_applicable: bool
    unknown_bucket_regions: int
    unlisted_buckets: int


def _get(sources, key, region):
    return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))


def _identifier(value):
    return isinstance(value, str) and bool(_ID.fullmatch(value))


def _index(source, field, action, validate=_identifier, *, empty_action=None):
    if source.status not in READABLE:
        return {}, source.status
    entry = source.entry
    if not entry or not isinstance(entry.data, _SEQ):
        return {}, "malformed"
    required_action = (empty_action or action) if not entry.data else action
    if required_action not in entry.api_calls:
        return {}, "malformed"
    rows = {}
    for row in entry.data:
        name = row.get(field) if isinstance(row, Mapping) else None
        if not validate(name) or name in rows:
            return {}, "malformed"
        rows[name] = row
    return rows, "collected" if rows else "collected_empty"


def _field(row, name):
    value = row.get(name)
    return value if isinstance(value, Mapping) else {}


def _number(value, lower, upper):
    return value if type(value) is int and lower <= value <= upper else None


def _dated(value):
    if isinstance(value, str) and len(value) == 10:
        try:
            if date.fromisoformat(value).isoformat() == value:
                return value
        except ValueError:
            pass
    return None


def _bucket(row):
    rules = row.get("Lifecycle")
    if not isinstance(rules, _SEQ):
        return Value(UNKNOWN), (), True
    if not rules:
        return Value("no_lifecycle"), (), False
    details, active, uncertain = [], set(), False
    for n, rule in enumerate(rules, 1):
        rule = rule if isinstance(rule, Mapping) else {}
        status, scope = rule.get("Status"), rule.get("Scope")
        days = _number(rule.get("ExpiryDays"), 1, 2**31 - 1)
        until = _dated(rule.get("ExpiryDate"))
        older = _number(rule.get("NoncurrentDays"), 1, 2**31 - 1)
        versions = _number(rule.get("NewerNoncurrentVersions"), 1, 100)
        marker = rule.get("ExpiredObjectDeleteMarker")
        details.append(
            Rule(
                "lifecycle_rule",
                str(n),
                (
                    Value(
                        "rule_enabled"
                        if status == "Enabled"
                        else "rule_disabled"
                        if status == "Disabled"
                        else UNKNOWN
                    ),
                    Value(scope if scope in ("whole_bucket", "filtered") else UNKNOWN),
                    *([Value("expiry_days", days)] if days is not None else []),
                    *([Value("expiry_date", until)] if until is not None else []),
                    *([Value("noncurrent_days", older)] if older is not None else []),
                    *([Value("retain_versions", versions)] if versions is not None else []),
                    *([Value("delete_marker")] if marker is True else []),
                ),
            )
        )
        if status == "Disabled":
            continue
        if (
            status != "Enabled"
            or scope not in ("whole_bucket", "filtered")
            or (days is None and until is None)
            or (days is not None and until is not None)
        ):
            # The projection does not distinguish an absent action from an omitted bad value.
            # Transitions, delete-marker cleanup and noncurrent deletion do not set current expiry.
            uncertain = True
        else:
            active.add(scope)
    state = (
        "whole_current"
        if "whole_bucket" in active
        else "filtered_current"
        if active
        else "current_unknown"
        if uncertain
        else "no_lifecycle"
    )
    return Value(state), tuple(details), uncertain


def _backup_days(row):
    days = _number(row.get("BackupRetentionPeriod"), 0, 35)
    return Value("rds_days", days) if days is not None else Value(UNKNOWN)


def _setting(kind, row):
    if kind == "dynamodb_table":
        state = _field(row, "TTL").get("Status")
        for valid in ("ENABLED", "DISABLED", "ENABLING", "DISABLING"):
            if state == valid:
                return Value(f"ttl_{valid.lower()}")
    elif kind == "sqs_queue":
        if (seconds := _number(row.get("RetentionSeconds"), 60, 1209600)) is not None:
            return Value("sqs_seconds", seconds)
    elif kind == "sns_topic":
        days = _number(row.get("ArchiveRetentionDays"), 1, 365)
        if (
            row.get("ArchiveEnabled") is True
            and days is not None
            and row.get("FifoTopic") is not False
        ):
            return Value("sns_days", days)
        if "ArchiveRetentionDays" not in row:
            if row.get("FifoTopic") is False and row.get("ArchiveEnabled") is not True:
                return Value("sns_standard")
            if row.get("ArchiveEnabled") is False and row.get("FifoTopic") is True:
                return Value("sns_disabled")
    elif kind in ("rds_instance", "rds_cluster"):
        return _backup_days(row)
    return Value(UNKNOWN)


def _log_value(row):
    days = _number(row.get("RetentionDays"), 1, 3653)
    if days is not None and "NeverExpires" not in row:
        return Value("days", days)
    if "RetentionDays" not in row and row.get("NeverExpires") is True:
        return Value("never")
    return Value(UNKNOWN)


def _plan_value(rule):
    lifecycle = _field(rule, "Lifecycle")
    days = _number(lifecycle.get("DeleteAfterDays"), -1, 2**31 - 1)
    event = lifecycle.get("DeleteAfterEvent")
    if event == "DELETE_AFTER_COPY" and days is None and "DeleteAfterDays" not in lifecycle:
        return Value("backup_after_copy")
    if days is not None and "DeleteAfterEvent" not in lifecycle:
        if days == -1:
            return Value("never")
        if days > 0:
            return Value("days", days)
    return Value(UNKNOWN)


def _plan_rules(row):
    rules = row.get("Rules")
    if not isinstance(rules, _SEQ) or not rules:
        return (), True
    details, partial = [], False
    for n, rule in enumerate(rules, 1):
        rule = rule if isinstance(rule, Mapping) else {}
        value = _plan_value(rule)
        details.append(Rule("backup_rule", str(n), (value,)))
        partial |= value.code == UNKNOWN
        copies = rule.get("CopyActions", ())
        if not isinstance(copies, _SEQ):
            partial = True
            continue
        for m, copy in enumerate(copies, 1):
            value = _plan_value(copy if isinstance(copy, Mapping) else {})
            details.append(Rule("backup_copy", f"{n}.{m}", (value,)))
            partial |= value.code == UNKNOWN
    return tuple(details), partial


def retention_expiry(captured_regions, sources, locations, settings, *, declarations):
    inventory = data_store_inventory(captured_regions, sources, locations)
    coverage = [Coverage(REGIONS, inventory.scope.source, inventory.scope.status)]
    coverage.extend(
        Coverage(_INVENTORY_KEYS[row.kind], row.source, row.status) for row in inventory.coverage
    )
    scope = set(captured_regions) | {
        c.source.region for c in inventory.coverage if c.source.region != "global"
    }
    scope.update(region for key, region in settings if key in (LOG_GROUPS, PLANS))
    by_pair = defaultdict(set)
    for store in inventory.stores:
        if store.kind in SETTINGS:
            key = SETTINGS[store.kind][0]
            pair = (key, "global" if key == BUCKETS else store.region)
            by_pair[pair].add(store.resource)
    verified = {
        (SETTINGS[audit.kind][0], audit.source.region)
        for audit in inventory.coverage
        if audit.kind in SETTINGS and audit.status in READABLE
    }
    fields = {key: (field, action) for key, field, action in SETTINGS.values()} | {
        LOG_GROUPS: ("LogGroupName", ACTION),
        PLANS: ("BackupPlanId", "backup:GetBackupPlan"),
    }
    indexes, audits = {}, {}
    pairs = set(by_pair) | {
        (key, region) for key in (LOG_GROUPS, PLANS) for region in scope or {"global"}
    }
    pairs.update(pair for pair, source in settings.items() if source.status != "not_collected")
    for key, region in sorted(pairs):
        source = _get(settings, key, region)
        field, action = fields[key]
        index, status = _index(
            source,
            field,
            action,
            log_group_name if key == LOG_GROUPS else _identifier,
            empty_action=_EMPTY_LIST_ACTION.get(key),
        )
        indexes[key, region] = index
        if (key, region) in verified and index.keys() - by_pair.get((key, region), set()):
            status = "partial"  # Drift from the inventory never proves absence.
        audits[key, region] = Coverage(key, source, status)

    def partial(pair):
        audit = audits[pair]
        if audit.status in READABLE:
            audits[pair] = Coverage(audit.key, audit.source, "partial")

    rows, unknown_buckets = [], 0
    for store in inventory.stores:
        kind, region, resource = store.kind, store.region, store.resource
        used = list(store.sources)
        value, rules = Value("application"), ()
        if kind in SETTINGS:
            key = SETTINGS[kind][0]
            pair = (key, "global" if key == BUCKETS else region)
            row = indexes[pair].get(resource, {})
            used.append(audits[pair].source)
            if key == BUCKETS:
                settings_region = bucket_region(row.get("Region"))
                conflict = settings_region and region not in (UNKNOWN, settings_region)
                if region == UNKNOWN and settings_region:
                    region = settings_region
                if conflict:
                    region, row = UNKNOWN, {}
                unknown_buckets += region == UNKNOWN
                value, rules, gap = _bucket(
                    row if row.get("Coverage") != "outside_confirmed_regions" else {}
                )
                if gap:
                    partial(pair)
            elif key == INSTANCE_SETTINGS and "DBClusterIdentifier" in row:
                parent = row.get("DBClusterIdentifier")
                cluster_pair = (CLUSTER_SETTINGS, region)
                used.append(_get(settings, *cluster_pair))
                value = (
                    _backup_days(indexes.get(cluster_pair, {}).get(parent, {}))
                    if _identifier(parent)
                    else Value(UNKNOWN)
                )
                if value.code == UNKNOWN:
                    if cluster_pair in audits:
                        partial(cluster_pair)
                    else:
                        audits[cluster_pair] = Coverage(CLUSTER_SETTINGS, used[-1], used[-1].status)
            else:
                value = _setting(kind, row)
            if value.code == UNKNOWN:
                partial(pair)
        rows.append(
            Row(
                kind,
                region,
                resource,
                value,
                tuple(used),
                declarations.get((kind, region, resource)),
                rules,
            )
        )

    for (key, region), index in indexes.items():
        if key not in (LOG_GROUPS, PLANS):
            continue
        source = audits[key, region].source
        for name, row in sorted(index.items()):
            if key == LOG_GROUPS:
                value = _log_value(row)
                if value.code == UNKNOWN:
                    partial((key, region))
                rows.append(Row("log_group", region, name, value, (source,)))
            else:
                rules, gap = _plan_rules(row)
                if gap:
                    partial((key, region))
                rows.append(
                    Row(
                        "backup_plan",
                        region,
                        name,
                        Value("backup_plan" if rules else UNKNOWN),
                        (source,),
                        rules=rules,
                    )
                )
    return Retention(
        tuple(sorted(rows, key=lambda row: (row.kind, row.region, row.resource))),
        (*coverage, *audits.values()),
        inventory.not_applicable
        and not rows
        and all(a.status in READABLE for a in audits.values()),
        unknown_buckets,
        inventory.unlisted_buckets,
    )
