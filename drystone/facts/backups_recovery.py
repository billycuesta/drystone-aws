"""Item 7.9: join saved recovery settings without inferring recoverability."""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.store_settings_archive import BUCKETS, QUEUES, TABLES, TOPICS
from drystone.collect.aws.backup_store_settings import PROTECTED_RESOURCES
from drystone.collect.aws.ebs_store_settings import VOLUME_SETTINGS
from drystone.collect.aws.efs_store_settings import FILE_SYSTEM_SETTINGS
from drystone.collect.aws.rds_store_settings import CLUSTER_SETTINGS, INSTANCE_SETTINGS
from drystone.facts.data_store_inventory import BUCKETS as INVENTORY_BUCKETS
from drystone.facts.data_store_inventory import REGIONAL_STORES, REGIONS, data_store_inventory
from drystone.logbook.store import SensitivityDeclaration
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.backups_recovery:backups_recovery"
CATEGORY = "sensitive_store_recovery_gap"
UNKNOWN = "unknown"
NA = "not_applicable"
READABLE = ("collected", "collected_empty")
STORE_SETTINGS = {
    "s3_bucket": (BUCKETS, "Bucket"),
    "rds_instance": (INSTANCE_SETTINGS, "DBInstanceIdentifier"),
    "rds_cluster": (CLUSTER_SETTINGS, "DBClusterIdentifier"),
    "dynamodb_table": (TABLES, "TableName"),
    "sqs_queue": (QUEUES, "QueueUrl"),
    "sns_topic": (TOPICS, "TopicArn"),
    "efs_file_system": (FILE_SYSTEM_SETTINGS, "FileSystemId"),
    "ebs_volume": (VOLUME_SETTINGS, "VolumeId"),
}
BACKUPS_KEYS = tuple(key for key, _ in STORE_SETTINGS.values())
INVENTORY_KEYS = {kind: key for key, (kind, _) in REGIONAL_STORES.items()} | {
    "s3_bucket": INVENTORY_BUCKETS,
}
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,1023}")
_ARN = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(?:[0-9]{12})?:[!-~]{1,2048}")
_BACKUP_TYPES = {
    "s3_bucket": ("s3", "", ("S3",)),
    "rds_instance": ("rds", "db:", ("RDS",)),
    "rds_cluster": ("rds", "cluster:", ("Aurora", "AURORA", "RDS")),
    "dynamodb_table": ("dynamodb", "table/", ("DynamoDB", "DYNAMODB")),
    "efs_file_system": ("elasticfilesystem", "file-system/", ("EFS",)),
    "ebs_volume": ("ec2", "volume/", ("EBS",)),
}


@dataclass(frozen=True)
class Controls:
    versioning: str = NA
    deletable: str = NA
    backups: str = NA
    pitr: str = NA
    backtrack: str = NA

    @property
    def unknown(self):
        return UNKNOWN in (self.versioning, self.deletable, self.backups, self.pitr, self.backtrack)

    @property
    def missing(self):
        return (
            self.versioning in ("suspended", "never_configured")
            or self.deletable == "unprotected"
            or self.backups in ("disabled", "not_configured")
            or self.pitr == "disabled"
        )


@dataclass(frozen=True)
class Store:
    kind: str
    region: str
    resource: str
    controls: Controls
    backup_service: str
    declaration: SensitivityDeclaration | None
    sources: tuple[RegionalCaptureEvidence, ...]

    @property
    def proposal(self):
        return bool(self.declaration and self.declaration.is_sensitive and self.controls.missing)


@dataclass(frozen=True)
class Coverage:
    key: str
    source: RegionalCaptureEvidence
    status: str


@dataclass(frozen=True)
class Recovery:
    stores: tuple[Store, ...]
    coverage: tuple[Coverage, ...]
    not_applicable: bool
    unknown_bucket_regions: int
    unlisted_buckets: int


def _get(sources, key, region):
    return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))


def _index(source, field, pattern, *, backup=False):
    if source.status not in READABLE:
        return {}, source.status
    data = source.entry.data if source.entry else None
    if not isinstance(data, (list, tuple)):
        return {}, "malformed"
    indexed = {}
    for row in data:
        name = row.get(field) if isinstance(row, Mapping) else None
        if (
            not isinstance(name, str)
            or not pattern.fullmatch(name)
            or name in indexed
            or (backup and not isinstance(row.get("ResourceType"), str))
        ):
            return {}, "malformed"
        indexed[name] = row
    return indexed, "collected" if indexed else "collected_empty"


def _flag(value, enabled, disabled):
    return enabled if value is True else disabled if value is False else UNKNOWN


def _status(value, *, enabled="ENABLED", disabled="DISABLED"):
    return "enabled" if value == enabled else "disabled" if value == disabled else UNKNOWN


def _field(row, name):
    value = row.get(name)
    return value if isinstance(value, Mapping) else {}


def _bucket(row):
    version = _field(row, "Versioning")
    status = version.get("Status")
    versioning = (
        "enabled"
        if status == "Enabled" and version.get("Configured") is not False
        else "suspended"
        if status == "Suspended" and version.get("Configured") is not False
        else "never_configured"
        if status is None and version.get("Configured") is False
        else UNKNOWN
    )
    return Controls(
        versioning=versioning,
        deletable=_flag(_field(row, "ObjectLock").get("Enabled"), "protected", "unprotected"),
    )


def _rds(kind, row, clusters):
    cluster = row.get("DBClusterIdentifier")
    retention_row = row
    if kind == "rds_instance" and cluster is not None:
        retention_row = clusters.get(cluster, {}) if isinstance(cluster, str) else {}
    retention = retention_row.get("BackupRetentionPeriod")
    backups = UNKNOWN
    if type(retention) is int and retention >= 0:
        backups = "enabled" if retention > 0 else "disabled"
    backtrack = NA
    if kind == "rds_cluster":
        window = row.get("BacktrackWindow")
        if type(window) is int and window >= 0:
            backtrack = "enabled" if window else "disabled"
        elif row.get("Engine") in (None, "aurora", "aurora-mysql"):
            backtrack = UNKNOWN
    return Controls(
        deletable=_flag(row.get("DeletionProtection"), "protected", "unprotected"),
        backups=backups,
        pitr=backups,
        backtrack=backtrack,
    )


def _controls(kind, row, clusters):
    if kind == "s3_bucket":
        return _bucket(row)
    if kind in ("rds_instance", "rds_cluster"):
        return _rds(kind, row, clusters)
    if kind == "dynamodb_table":
        backup = _field(row, "Backups")
        return Controls(
            deletable=_flag(row.get("DeletionProtectionEnabled"), "protected", "unprotected"),
            backups=_status(backup.get("ContinuousStatus")),
            pitr=_status(backup.get("PitrStatus")),
        )
    if kind == "efs_file_system":
        policy = _field(row, "BackupPolicy").get("Status")
        return Controls(backups="not_configured" if policy == "NOT_CONFIGURED" else _status(policy))
    return Controls()


def _backup_service(store, listing, *, account_id, partition):
    if store.kind not in _BACKUP_TYPES:
        return NA
    if listing is None:
        return UNKNOWN
    region = store.region
    service, prefix, types = _BACKUP_TYPES[store.kind]
    scope = ":" if store.kind == "s3_bucket" else f"{region}:{account_id}"
    arn = f"arn:{partition}:{service}:{scope}:{prefix}{store.resource}"
    record = listing.get(arn)
    if record is None:
        return "not_in_backup"
    if record.get("ResourceType") not in types:
        return UNKNOWN
    point = record.get("LastRecoveryPointArn")
    return (
        "recovery_point_saved"
        if isinstance(point, str) and _ARN.fullmatch(point)
        else "declared_no_recovery_point"
    )


def backups_recovery(
    captured_regions, sources, locations, settings, *, declarations, account_id, partition
):
    inventory = data_store_inventory(captured_regions, sources, locations)
    coverage = [Coverage(REGIONS, inventory.scope.source, inventory.scope.status)]
    coverage.extend(
        Coverage(INVENTORY_KEYS[row.kind], row.source, row.status) for row in inventory.coverage
    )
    fields = {key: field for key, field in STORE_SETTINGS.values()}
    verified = {
        (STORE_SETTINGS[row.kind][0], row.source.region)
        for row in inventory.coverage
        if row.status in READABLE
    }
    identifiers = {}
    for store in inventory.stores:
        key = STORE_SETTINGS[store.kind][0]
        region = "global" if store.kind == "s3_bucket" else store.region
        identifiers.setdefault((key, region), set()).add(store.resource)
    needed = set(identifiers)
    backup_regions = (
        set(captured_regions)
        | {row.source.region for row in inventory.coverage if row.source.region != "global"}
        | {store.region for store in inventory.stores if store.region != UNKNOWN}
    )
    if not inventory.not_applicable:
        needed.update((PROTECTED_RESOURCES, region) for region in backup_regions)
        if not backup_regions:
            needed.add((PROTECTED_RESOURCES, "global"))
    # Inspect any attempted read, and any missing read a store depends on.
    pairs = needed | {pair for pair, source in settings.items() if source.status != "not_collected"}
    indexes, audits = {}, {}
    for key, region in sorted(pairs):
        backup = key == PROTECTED_RESOURCES
        src = _get(settings, key, region)
        index, status = _index(
            src,
            "ResourceArn" if backup else fields[key],
            _ARN if backup else _IDENTIFIER,
            backup=backup,
        )
        if status in READABLE:
            pair = (key, region)
            indexes[pair] = index
            if pair in verified and index.keys() - identifiers.get(pair, set()):
                # A newer settings listing can expose drift from the linked inventory.
                status = "partial"
        audits[(key, region)] = Coverage(key, src, status)

    def partial(key, region):
        pair = (key, region)
        audit = audits.get(pair, Coverage(key, _get(settings, key, region), "not_collected"))
        if audit.status in READABLE:
            audit = Coverage(key, audit.source, "partial")
        audits[pair] = audit

    stores = []
    for store in inventory.stores:
        key, _ = STORE_SETTINGS[store.kind]
        regional = (key, "global" if store.kind == "s3_bucket" else store.region)
        row = indexes.get(regional, {}).get(store.resource)
        cluster_key = (CLUSTER_SETTINGS, store.region)
        clusters = indexes.get(cluster_key, {})
        controls = _controls(store.kind, row or {}, clusters)
        used = [regional]
        if row is None or controls.unknown:
            partial(*regional)
        if store.kind == "rds_instance" and row and row.get("DBClusterIdentifier") is not None:
            used.append(cluster_key)
            if controls.backups == UNKNOWN:
                partial(*cluster_key)
        backup_key = (PROTECTED_RESOURCES, store.region)
        service = _backup_service(
            store,
            indexes.get(backup_key),
            account_id=account_id,
            partition=partition,
        )
        if store.kind in _BACKUP_TYPES and store.region != UNKNOWN:
            used.append(backup_key)
            if service in (UNKNOWN, "declared_no_recovery_point"):
                partial(*backup_key)
        row_sources = (*store.sources, *(_get(settings, *pair) for pair in used))
        stores.append(
            Store(
                store.kind,
                store.region,
                store.resource,
                controls,
                service,
                declarations.get((store.kind, store.region, store.resource)),
                row_sources,
            )
        )
    return Recovery(
        tuple(stores),
        (*coverage, *audits.values()),
        inventory.not_applicable and all(audit.status in READABLE for audit in audits.values()),
        inventory.unknown_bucket_regions,
        inventory.unlisted_buckets,
    )
