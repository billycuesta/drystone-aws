"""Item 7.1: inventories contain identifiers, not data classifications."""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.s3_destination_archive import bucket_name, bucket_region
from drystone.collect.aws.inventory import INVENTORY_ACTIONS
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.data_store_inventory:data_store_inventory"
REGIONS = "inventory/regions"
BUCKETS = "inventory/s3_buckets"
BUCKET_KIND = "s3_bucket"
REGIONAL_STORES = {
    "inventory/rds_instances": ("rds_instance", "DBInstanceIdentifier"),
    "inventory/rds_clusters": ("rds_cluster", "DBClusterIdentifier"),
    "inventory/dynamodb_tables": ("dynamodb_table", "TableName"),
    "inventory/sqs_queues": ("sqs_queue", "QueueUrl"),
    "inventory/sns_topics": ("sns_topic", "TopicArn"),
    "inventory/efs_file_systems": ("efs_file_system", "FileSystemId"),
    "inventory/ec2_volumes": ("ebs_volume", "VolumeId"),
}
_NAME_MARKERS = frozenset({"pii", "phi", "pci", "sensitive", "confidential", "restricted"})
_OPT_IN = ("opt-in-not-required", "opted-in", "not-opted-in")
_SEQUENCE = (list, tuple)


@dataclass(frozen=True)
class Store:
    kind: str
    region: str
    resource: str
    name_hints: tuple[str, ...]
    sources: tuple[RegionalCaptureEvidence, ...]


@dataclass(frozen=True)
class Coverage:
    kind: str
    source: RegionalCaptureEvidence
    status: str


@dataclass(frozen=True)
class Inventory:
    stores: tuple[Store, ...]
    coverage: tuple[Coverage, ...]
    scope: Coverage
    unknown_bucket_regions: int
    unlisted_buckets: int
    locations: RegionalCaptureEvidence | None

    @property
    def not_applicable(self):
        return (
            self.scope.status == "collected"
            and not self.stores
            and not self.unlisted_buckets
            and all(row.status == "collected_empty" for row in self.coverage)
        )


def _get(sources, key, region):
    return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))


def _read(source, key):
    if source.status != "collected":
        return None, source.status
    if source.entry.api_calls != INVENTORY_ACTIONS[key]:
        return None, "malformed"
    return source.entry.data, "collected"


def enabled_region_coverage(source, captured_regions):
    """Compare a validated enabled-region list with the saved capture's region scope."""
    data, status = _read(source, REGIONS)
    if status != "collected":
        return set(), status
    if not isinstance(data, _SEQUENCE):
        return set(), "malformed"
    indexed = {}
    for row in data:
        if not isinstance(row, Mapping):
            return set(), "malformed"
        name, opt_in = bucket_region(row.get("RegionName")), row.get("OptInStatus")
        if name is None or name in indexed or opt_in not in _OPT_IN:
            return set(), "malformed"
        indexed[name] = opt_in
    enabled = {name for name, opt_in in indexed.items() if opt_in != "not-opted-in"}
    covered = set(captured_regions) - {"global"}
    return enabled, "collected" if enabled and enabled == covered else "partial"


def confirmed_region_scope(source, captured_regions):
    """Enabled regions as the confirmed capture sees them: (in scope, status, outside).

    Regions the confirmed capture covers are in scope. An enabled region outside it is
    returned as ``outside`` and is never read. The status is ``collected`` when every
    covered region is enabled. Other statuses, and captures without a scope, pass through.
    """
    enabled, status = enabled_region_coverage(source, captured_regions)
    covered = set(captured_regions) - {"global"}
    if not covered or status not in ("collected", "partial"):
        return enabled, status, ()
    outside = tuple(sorted(enabled - covered))
    return covered, ("collected" if covered <= enabled else "partial"), outside


def _identifiers(source, key, field):
    data, status = _read(source, key)
    if status != "collected":
        return (), status
    if not isinstance(data, Mapping):
        return (), "malformed"
    count, rows = data.get("count"), data.get("resources")
    if type(count) is not int or not isinstance(rows, _SEQUENCE) or count != len(rows):
        return (), "malformed"
    identifiers = set()
    for row in rows:
        value = row.get(field) if isinstance(row, Mapping) else None
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= 1024
            or not value.isprintable()
            or any(char.isspace() or char == "|" for char in value)
            or (key == BUCKETS and not bucket_name(value))
            or value in identifiers
        ):
            return (), "malformed"
        identifiers.add(value)
    return tuple(sorted(identifiers)), "collected" if count else "collected_empty"


def _bucket_regions(source):
    if (
        not source
        or source.status != "collected"
        or "s3:ListAllMyBuckets" not in source.entry.api_calls
        or not isinstance(source.entry.data, _SEQUENCE)
    ):
        return {}
    regions = {}
    for row in source.entry.data:
        if not isinstance(row, Mapping) or not (name := bucket_name(row.get("Name"))):
            continue
        region = (
            bucket_region(row.get("Region")) if row.get("RegionStatus") == "collected" else None
        )
        # A conflicting or partially read duplicate does not establish a location.
        if regions.setdefault(name, region) != region:
            regions[name] = None
    return regions


def _name_hints(kind, resource):
    if kind in ("efs_file_system", "ebs_volume"):
        return ()  # The inventory keeps opaque identifiers, not names.
    if kind == "sqs_queue":
        resource = resource.rsplit("/", 1)[-1]
    elif kind == "sns_topic":
        resource = resource.rsplit(":", 1)[-1]
    return tuple(sorted(_NAME_MARKERS.intersection(re.split(r"[^a-z0-9]+", resource.lower()))))


def data_store_inventory(captured_regions, sources, locations):
    region_source = _get(sources, REGIONS, "global")
    enabled, status = enabled_region_coverage(region_source, captured_regions)
    scope = Coverage("regions", region_source, status)
    stores, coverage = [], []
    regional_scope = sorted(enabled | set(captured_regions))
    inventory_keys = [(BUCKETS, BUCKET_KIND, "Name", ("global",))]
    inventory_keys.extend(
        (key, kind, field, regional_scope) for key, (kind, field) in REGIONAL_STORES.items()
    )
    bucket_regions = _bucket_regions(locations)
    unknown_buckets = unlisted = 0
    for key, kind, field, regions in inventory_keys:
        for region in regions:
            source = _get(sources, key, region)
            ids, status = _identifiers(source, key, field)
            coverage.append(Coverage(kind, source, status))
            if key == BUCKETS and status in ("collected", "collected_empty"):
                unlisted = len(bucket_regions.keys() - set(ids))
            for resource in ids:
                if key == BUCKETS:
                    location = bucket_regions.get(resource)
                    unknown_buckets += location is None
                    store_region = location or "unknown"
                    row_sources = (source, locations) if location is not None else (source,)
                else:
                    store_region, row_sources = region, (source,)
                stores.append(
                    Store(kind, store_region, resource, _name_hints(kind, resource), row_sources)
                )
    return Inventory(tuple(stores), tuple(coverage), scope, unknown_buckets, unlisted, locations)
