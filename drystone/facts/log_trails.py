"""Items 9.1 and 9.2: trails and their exclusions, from saved configuration only.

Nothing here reads log contents. Scope comes from the trail properties, logging
state and selectors from the management event coverage, and the destination
class from the saved bucket inventory. Foreign bucket names are classed and never
stored; trail names are the last segment of the saved trail ARN. Delivery errors
are not saved, so only the logging state is judged.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from drystone.project.snapshots import RegionalCaptureEvidence

ITEM_TRAILS = "9.1"
ITEM_EXCLUSIONS = "9.2"
ITEMS = (ITEM_TRAILS, ITEM_EXCLUSIONS)
COVERAGE = "cloudtrail/management_event_coverage"
PROPERTIES = "cloudtrail/trail_properties"
DESCRIPTIONS = "cloudtrail/trail_log_groups"
DESTINATIONS = "s3/trail_destinations"
INVENTORY_BUCKETS = "inventory/s3_buckets"
READABLE = ("collected", "collected_empty")
GLOBAL = "global"
REGIONAL_KEYS = (COVERAGE, PROPERTIES, DESCRIPTIONS)
CATEGORY_NO_ALL_REGION = "trail_no_all_region"
CATEGORY_STOPPED = "trail_stopped"
_ARN = re.compile(r"arn:[a-z-]+:cloudtrail:[a-z0-9-]+:[0-9]{12}:trail/[A-Za-z0-9._-]{1,128}")
_TRAIL_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}")
FOREIGN_PREFIX = "name:"
_READ_WRITE = frozenset({"All", "ReadOnly", "WriteOnly"})
_SOURCE = re.compile(r"[a-z0-9-]{1,63}\.amazonaws\.com")
_DATA_TYPE = re.compile(r"AWS::[A-Za-z0-9]{1,40}::[A-Za-z0-9]{1,40}")


@dataclass(frozen=True)
class Trail:
    arn: str
    name: str
    home_region: str
    scope: str
    state: str
    destination: str
    management: str
    read_write: tuple[str, ...]
    excluded_sources: tuple[str, ...]
    data_families: tuple[str, ...]
    sources: tuple[RegionalCaptureEvidence, ...] = field(default=())
    multi_region: bool | None = None  # the saved IsMultiRegionTrail property, whatever the scope


@dataclass(frozen=True)
class TrailReview:
    trails: tuple[Trail, ...]
    gaps: tuple[tuple[str, str, str], ...]
    complete: bool
    inventory_readable: bool
    sources: tuple[RegionalCaptureEvidence, ...] = field(default=())
    regions: tuple[str, ...] = ()

    def proposals(self) -> tuple[tuple[str, str, Trail | None], ...]:
        """(category, dependency, trail) for provable gaps; empty unless evidence is complete."""
        if not self.complete:
            return ()
        broad = [t for t in self.trails if t.scope in ("multi", "organization")]
        covered = {
            t.home_region for t in self.trails if t.scope == "single" and t.state == "logging"
        }
        open_regions = [region for region in self.regions if region not in covered]
        found = []
        # A region covered by its own logging single-region trail is not a gap.
        if not broad and (open_regions or not self.regions):
            found.append((CATEGORY_NO_ALL_REGION, "account:no-all-region-trail", None))
        for trail in broad:
            if trail.state == "stopped":
                found.append((CATEGORY_STOPPED, f"trail:{trail.arn}", trail))
        return tuple(found)


def _rows(source: RegionalCaptureEvidence | None) -> list[Mapping] | None:
    if source is None or source.status not in READABLE or not source.entry:
        return None
    data = source.entry.data
    if isinstance(data, Mapping):  # listings keep their rows under "resources"
        data = data.get("resources")
    if not isinstance(data, (list, tuple)):
        return None
    return [row for row in data if isinstance(row, Mapping)]


def trail_key(row: Mapping) -> str | None:
    """Join key of a saved trail row: its ARN, or the name of another account's trail."""
    arn = row.get("TrailARN")
    if isinstance(arn, str) and _ARN.fullmatch(arn):
        return arn
    name = row.get("TrailName")
    if isinstance(name, str) and _TRAIL_NAME.fullmatch(name):
        return FOREIGN_PREFIX + name
    return None


def _name(key: str) -> str:
    if key.startswith(FOREIGN_PREFIX):
        return key[len(FOREIGN_PREFIX) :]
    return key.rsplit("/", 1)[-1]


def _selectors(coverage: Mapping) -> tuple[list[Mapping], list[Mapping]]:
    basic = [s for s in coverage.get("EventSelectors") or [] if isinstance(s, Mapping)]
    advanced = [s for s in coverage.get("AdvancedEventSelectors") or [] if isinstance(s, Mapping)]
    return basic, advanced


def _fields(advanced: Iterable[Mapping], name: str, op: str) -> list[str]:
    values = []
    for selector in advanced:
        for fs in selector.get("FieldSelectors") or []:
            if isinstance(fs, Mapping) and fs.get("Field") == name:
                values.extend(v for v in fs.get(op) or [] if isinstance(v, str))
    return values


def _exclusions(coverage: Mapping) -> tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    basic, advanced = _selectors(coverage)
    if not basic and not advanced:
        return "unknown", (), (), ()
    management = any(s.get("IncludeManagementEvents") is True for s in basic) or (
        "Management" in _fields(advanced, "eventCategory", "Equals")
    )
    # Closed list: any other value, or none, is shown as unknown.
    read_write = sorted(
        {
            value
            if isinstance(value := s.get("ReadWriteType"), str) and value in _READ_WRITE
            else "unknown"
            for s in basic
        }
    )
    excluded = sorted(
        {v for v in _fields(advanced, "eventSource", "NotEquals") if _SOURCE.fullmatch(v)}
    )
    data = [
        resource.get("Type")
        for s in basic
        for resource in s.get("DataResources") or []
        if isinstance(resource, Mapping)
    ]
    data += _fields(advanced, "resources.type", "Equals")
    families = sorted({t for t in data if isinstance(t, str) and _DATA_TYPE.fullmatch(t)})
    return ("yes" if management else "no"), tuple(read_write), tuple(excluded), tuple(families)


def _saved_destination(row: Mapping, names: set, readable: bool) -> str:
    """Destination class of a saved trail row. A kept name is judged by the inventory;
    a saved class (foreign or unknown bucket, no name) is taken as saved."""
    if (cls := row.get("S3BucketClass")) is not None:
        return {"outside_inventory": "outside", "unknown": "unknown"}.get(cls, "unknown")
    bucket = row.get("S3BucketName")
    if bucket is None:
        return "none"
    if not readable:
        return "unknown"
    return "own" if bucket in names else "outside"


_ACCESS_CODES = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Forbidden"}
)


def _listing_status(code: str) -> str:
    return "access_denied" if code in _ACCESS_CODES else "error"


def trail_review(
    regions: Iterable[str], sources: Mapping[tuple[str, str], RegionalCaptureEvidence]
):
    regions = tuple(regions)
    gaps = tuple(
        (
            key,
            region,
            sources.get((key, region), RegionalCaptureEvidence(region, "not_collected")).status,
        )
        for key in REGIONAL_KEYS
        for region in regions
        if _rows(sources.get((key, region))) is None
    )
    bucket_source = sources.get((INVENTORY_BUCKETS, GLOBAL))
    buckets = _rows(bucket_source)
    names = {b.get("Name") for b in buckets or [] if isinstance(b.get("Name"), str)}
    coverage: dict[str, tuple[Mapping, RegionalCaptureEvidence]] = {}
    for region in regions:
        source = sources.get((COVERAGE, region))
        for row in _rows(source) or []:
            arn = trail_key(row)
            if arn is None:
                continue
            home = row.get("HomeRegion") or region
            if arn not in coverage or home == region:
                coverage[arn] = (row, source)
    props: dict[str, Mapping] = {}
    for region in regions:
        for row in _rows(sources.get((PROPERTIES, region))) or []:
            arn = trail_key(row)
            if arn is not None:
                props.setdefault(arn, row)
    readable_inventory = not (bucket_source is None or buckets is None)
    destinations: dict[str, str] = {}
    for region in regions:
        for row in _rows(sources.get((DESCRIPTIONS, region))) or []:
            arn = trail_key(row)
            if arn is not None:
                destinations.setdefault(arn, _saved_destination(row, names, readable_inventory))
    trails = []
    for arn, (row, source) in sorted(coverage.items()):
        prop = props.get(arn, {})
        if prop.get("IsOrganizationTrail") is True:
            scope = "organization"
        elif prop.get("IsMultiRegionTrail") is True:
            scope = "multi"
        elif prop.get("IsMultiRegionTrail") is False:
            scope = "single"
        else:
            scope = "unknown"
        multi = prop.get("IsMultiRegionTrail")
        state = {True: "logging", False: "stopped"}.get(row.get("IsLogging"), "unknown")
        destination = destinations.get(arn, "unknown")
        management, read_write, excluded, families = _exclusions(row)
        trails.append(
            Trail(
                arn=arn,
                name=_name(arn),
                home_region=str(row.get("HomeRegion") or ""),
                scope=scope,
                multi_region=multi if type(multi) is bool else None,
                state=state,
                destination=destination,
                management=management,
                read_write=read_write,
                excluded_sources=excluded,
                data_families=families,
                sources=tuple(
                    s
                    for s in (
                        source,
                        sources.get((PROPERTIES, row.get("HomeRegion"))),
                        sources.get((DESCRIPTIONS, row.get("HomeRegion"))),
                    )
                    if s is not None
                ),
            )
        )
    # A failed account listing leaves each bucket class unknown: declared per region by code.
    listing_gaps = tuple(
        (DESCRIPTIONS, region, _listing_status(row["BucketListingCode"]))
        for region in regions
        for row in _rows(sources.get((DESCRIPTIONS, region))) or []
        if isinstance(row.get("BucketListingCode"), str)
    )
    gaps = tuple(dict.fromkeys(gaps + listing_gaps))
    complete = not gaps and buckets is not None
    readable = tuple(
        source
        for (key, _), source in sources.items()
        if key in REGIONAL_KEYS and _rows(source) is not None
    )
    return TrailReview(tuple(trails), gaps, complete, buckets is not None, readable, regions)
