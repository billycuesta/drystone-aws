"""CloudTrail collector: management-event coverage per region.

``cloudtrail/management_event_coverage`` is evaluated per region (catalog:
regional evaluation + multi-region trails). ``DescribeTrails`` runs against the
evaluated region with ``includeShadowTrails=True``; per-trail detail calls
(``GetTrailStatus``, ``GetEventSelectors``) must be made against the trail's
HOME region for shadow trails, so they use a home-region client. Zero trails is
a real collected ``[]``; any sub-call failure makes the whole region entry an
error (never partial trail data).
"""

import re
from collections.abc import Callable, Iterable
from typing import Any

from drystone.audit.data_access_archive import aws_error_code
from drystone.collect.base import (
    CollectionContext,
    Collector,
    _build_entry,
)
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEY_COVERAGE = "cloudtrail/management_event_coverage"
TRAIL_DESCRIPTIONS_KEY = "cloudtrail/trail_log_groups"
# An AWS error code is a short token; anything else is replaced by the generic code.
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,79}")
# Ownership of bucket names comes from one account bucket listing per capture. A name
# in that listing is kept; any other bucket is saved as a class only, never as a name.
BUCKET_LIST_CALL = "s3:ListAllMyBuckets"
OUTSIDE_INVENTORY = "outside_inventory"
UNKNOWN_CLASS = "unknown"
OTHER_ACCOUNT = "other_account"
NOT_KEPT = "not_kept"
_MAX_BUCKET_PAGES = 1000
_MALFORMED_LISTING = "MalformedBucketListing"
_OWN_UNIDENTIFIED = ("arn:aws:s3", "arn:aws:s3:::")  # every bucket: names none
# Same patterns as drystone/facts/log_trails.py, which reads these values.
_EVENT_SOURCE = re.compile(r"[a-z0-9-]{1,63}\.amazonaws\.com")
_DATA_TYPE = re.compile(r"AWS::[A-Za-z0-9]{1,40}::[A-Za-z0-9]{1,40}")
_READ_WRITE = frozenset({"All", "ReadOnly", "WriteOnly"})
_EVENT_CATEGORIES = frozenset({"Management", "Data", "Insight", "NetworkActivity"})
_FIELD_NAME = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,63}")
# Advanced selector fields whose values are kept. Every other field (free text, ARNs,
# identities) is counted, never kept, and its name is kept only when it is a plain token.
_ADVANCED_KEPT_FIELDS = frozenset({"eventCategory", "readOnly", "eventSource", "resources.type"})
_ADVANCED_OPS = ("Equals", "StartsWith", "EndsWith", "NotEquals", "NotStartsWith", "NotEndsWith")


def _capture(ctx):
    # The recorder is unique to each persisted capture; session/clock cover direct runs.
    return (ctx.raw_recorder or ctx.session, ctx.account_id, ctx.partition, ctx.clock)


def _bucket_names(ctx) -> tuple[frozenset[str] | None, str | None]:
    """Names of the account's buckets, or (None, code) when the listing is incomplete."""
    try:
        client = ctx.client("s3", ctx.regions[0])
        names: list[str] = []
        token: str | None = None
        for _ in range(_MAX_BUCKET_PAGES):
            response = client.list_buckets(**({"ContinuationToken": token} if token else {}))
            buckets = response.get("Buckets")
            if not isinstance(buckets, list):
                return None, _MALFORMED_LISTING
            for bucket in buckets:
                if not isinstance(bucket, dict) or not isinstance(bucket.get("Name"), str):
                    return None, _MALFORMED_LISTING
                names.append(bucket["Name"])
            token = response.get("ContinuationToken")
            if not isinstance(token, str) or not token:
                return frozenset(names), None
    except Exception as exc:  # noqa: BLE001 - an unknown listing is a declared limit, not a failure
        return None, _code(exc)
    return None, _MALFORMED_LISTING  # more pages than the bound: incomplete


def _listing_fields(bucket: Any, code: str | None) -> dict[str, Any]:
    """A failed listing is declared on rows that name a bucket, as its AWS error code only."""
    return {"BucketListingCode": code} if code and isinstance(bucket, str) else {}


def _account_of(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[4] if len(parts) >= 6 and parts[0] == "arn" else None


def _log_group_fields(arn: Any, account_id: str) -> dict[str, Any]:
    if not isinstance(arn, str):
        return {"CloudWatchLogsLogGroupArn": None}
    if _account_of(arn) == account_id:
        return {"CloudWatchLogsLogGroupArn": arn}
    return {"CloudWatchLogsLogGroupInAccount": False}


def _bucket_fields(bucket: Any, inventory: frozenset[str] | None) -> dict[str, Any]:
    if not isinstance(bucket, str):
        return {"S3BucketName": None}
    if inventory is None:
        return {"S3BucketClass": UNKNOWN_CLASS}
    if bucket in inventory:
        return {"S3BucketName": bucket}
    return {"S3BucketClass": OUTSIDE_INVENTORY}


def _kms_fields(key: Any, account_id: str) -> dict[str, Any]:
    if not isinstance(key, str):
        return {"KmsKeyId": None}
    if key.startswith("arn:") and _account_of(key) != account_id:
        return {"KmsKeyInAccount": False}
    return {"KmsKeyId": key}


def _resource_class(value: str, account_id: str, inventory: frozenset[str] | None) -> str:
    """Fail closed: "own" only when the value provably belongs to the audited account."""
    if value in _OWN_UNIDENTIFIED:
        return "own"
    parts = value.split(":")
    if len(parts) < 6 or parts[0] != "arn" or not parts[2]:
        return UNKNOWN_CLASS
    if parts[2] == "s3":
        bucket = parts[5].split("/", 1)[0]
        if parts[4] or not bucket or inventory is None:
            return UNKNOWN_CLASS
        return "own" if bucket in inventory else OUTSIDE_INVENTORY
    if not parts[4]:
        return UNKNOWN_CLASS
    return "own" if parts[4] == account_id else OTHER_ACCOUNT


def _classify_values(values: Any, account_id: str, inventory: frozenset[str] | None):
    kept: list[str] = []
    counts: dict[str, int] = {}
    for value in values if isinstance(values, (list, tuple)) else ():
        if not isinstance(value, str):
            cls = UNKNOWN_CLASS  # unparsable: counted, never kept
        else:
            cls = _resource_class(value, account_id, inventory)
        if cls == "own":
            kept.append(value)
        else:
            counts[cls] = counts.get(cls, 0) + 1
    return kept, counts


def _add(counts: dict[str, int], found: dict[str, int]) -> None:
    for cls, count in found.items():
        counts[cls] = counts.get(cls, 0) + count


def _with_counts(row: dict[str, Any], counts: dict[str, int]) -> dict[str, Any]:
    return {**row, "ClassCounts": dict(sorted(counts.items()))} if counts else row


def _value_rule(field: str):
    if field == "eventCategory":
        return lambda value: value in _EVENT_CATEGORIES
    if field == "readOnly":
        return lambda value: value in ("true", "false")
    if field == "eventSource":
        return lambda value: _EVENT_SOURCE.fullmatch(value) is not None
    return lambda value: _DATA_TYPE.fullmatch(value) is not None  # resources.type


def _data_resource(resource: dict[str, Any], account_id: str, inventory) -> dict[str, Any]:
    """Type (validated) and the kept own values; every other value is counted by class."""
    row: dict[str, Any] = {}
    counts: dict[str, int] = {}
    kind = resource.get("Type")
    if isinstance(kind, str) and _DATA_TYPE.fullmatch(kind):
        row["Type"] = kind
    else:
        counts[NOT_KEPT] = 1
    row["Values"], found = _classify_values(resource.get("Values"), account_id, inventory)
    _add(counts, found)
    return _with_counts(row, counts)


def _basic_selector(selector: dict[str, Any], account_id: str, inventory) -> dict[str, Any]:
    """Closed fields only: no other key of the selector is saved."""
    out: dict[str, Any] = {}
    counts: dict[str, int] = {}
    if isinstance(rw := selector.get("ReadWriteType"), str) and rw in _READ_WRITE:
        out["ReadWriteType"] = rw
    if isinstance(manage := selector.get("IncludeManagementEvents"), bool):
        out["IncludeManagementEvents"] = manage
    sources = selector.get("ExcludeManagementEventSources")
    if isinstance(sources, (list, tuple)):
        kept = []
        for source in sources:
            if isinstance(source, str) and _EVENT_SOURCE.fullmatch(source):
                kept.append(source)
            else:
                counts[NOT_KEPT] = counts.get(NOT_KEPT, 0) + 1
        out["ExcludeManagementEventSources"] = kept
    resources = selector.get("DataResources")
    if isinstance(resources, (list, tuple)):
        out["DataResources"] = []
        for resource in resources:
            if isinstance(resource, dict):
                out["DataResources"].append(_data_resource(resource, account_id, inventory))
            else:
                counts[NOT_KEPT] = counts.get(NOT_KEPT, 0) + 1
    return _with_counts(out, counts)


def _advanced_selector(selector: dict[str, Any], account_id: str, inventory) -> dict[str, Any]:
    """Only the field selectors are saved; the selector name is free text and is dropped."""
    fields: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for field in selector.get("FieldSelectors") or []:
        name = field.get("Field") if isinstance(field, dict) else None
        if not isinstance(name, str) or _FIELD_NAME.fullmatch(name) is None:
            counts[NOT_KEPT] = counts.get(NOT_KEPT, 0) + 1
            continue
        out: dict[str, Any] = {"Field": name}
        field_counts: dict[str, int] = {}
        for op in _ADVANCED_OPS:
            if op not in field:
                continue
            values = field[op]
            if not isinstance(values, (list, tuple)):
                field_counts[NOT_KEPT] = field_counts.get(NOT_KEPT, 0) + 1
            elif name == "resources.ARN":
                out[op], found = _classify_values(values, account_id, inventory)
                _add(field_counts, found)
            elif name in _ADVANCED_KEPT_FIELDS:
                rule = _value_rule(name)
                out[op] = [value for value in values if isinstance(value, str) and rule(value)]
                dropped = len(values) - len(out[op])
                if dropped:
                    field_counts[NOT_KEPT] = field_counts.get(NOT_KEPT, 0) + dropped
            else:
                field_counts[NOT_KEPT] = field_counts.get(NOT_KEPT, 0) + len(values)
        fields.append(_with_counts(out, field_counts))
    return _with_counts({"FieldSelectors": fields}, counts)


def _selectors_for_save(
    coverage: Any, account_id: str, inventory: frozenset[str] | None
) -> tuple[list[Any], list[Any]]:
    """Event selectors rebuilt from closed fields; foreign values replaced by counts."""
    basic = [
        _basic_selector(selector, account_id, inventory)
        for selector in coverage.get("EventSelectors") or []
        if isinstance(selector, dict)
    ]
    advanced = [
        _advanced_selector(selector, account_id, inventory)
        for selector in coverage.get("AdvancedEventSelectors") or []
        if isinstance(selector, dict)
    ]
    return basic, advanced


def _trail_ref(arn: str, account_id: str) -> dict[str, str]:
    """The ARN of an audited-account trail; for any other account, only the trail name."""
    parts = arn.split(":")
    if len(parts) >= 6 and parts[4] == account_id:
        return {"TrailARN": arn}
    return {"TrailName": arn.rsplit("/", 1)[-1]}


def _code(exc: BaseException) -> str:
    if isinstance(exc, MalformedTrailResponse):
        return "MalformedTrailResponse"
    code = error_code(exc)
    if isinstance(code, str) and _CODE.fullmatch(code):
        return code
    return aws_error_code(None)


def _failure_entry(ctx, *, key, region, api_calls, exc, service_disabled):
    """Failure entry that keeps the AWS error code only, never the message text."""
    code = _code(exc)
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=classify_error(exc, service_disabled=service_disabled),
        data=None,
        api_calls=api_calls,
        code=code,
        message=code,
    )


class CloudTrailCollector(Collector):
    service = "cloudtrail"
    scope = "regional"
    produces = {
        _KEY_COVERAGE: (
            "cloudtrail:DescribeTrails",
            "cloudtrail:GetTrailStatus",
            "cloudtrail:GetEventSelectors",
            BUCKET_LIST_CALL,
        ),
        TRAIL_DESCRIPTIONS_KEY: ("cloudtrail:DescribeTrails", BUCKET_LIST_CALL),
    }

    def __init__(
        self,
        observe_trails: Callable[[CollectionContext, str, list[dict[str, Any]]], None]
        | None = None,
    ) -> None:
        self._observe_trails = observe_trails
        self._inventory_capture: Any = None
        self._inventory_result: tuple[frozenset[str] | None, str | None] = (None, None)

    def _inventory(self, ctx: CollectionContext) -> tuple[frozenset[str] | None, str | None]:
        """The account's bucket names and listing code for this capture: one listing, reused."""
        capture = _capture(ctx)
        if capture != self._inventory_capture:
            self._inventory_capture = capture
            self._inventory_result = _bucket_names(ctx)
        return self._inventory_result

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            try:
                listed = (
                    ctx.client("cloudtrail", region)
                    .describe_trails(includeShadowTrails=True)
                    .get("trailList")
                    or []
                )
            except Exception as exc:  # noqa: BLE001 - both inventories unknown
                for key in (TRAIL_DESCRIPTIONS_KEY, _KEY_COVERAGE):
                    yield _failure_entry(
                        ctx,
                        key=key,
                        region=region,
                        api_calls=self.produces[key],
                        exc=exc,
                        service_disabled=(),
                    )
                continue
            inventory, listing_code = self._inventory(ctx)
            descriptions = [
                {
                    **_trail_ref(trail["TrailARN"], ctx.account_id),
                    **_log_group_fields(trail.get("CloudWatchLogsLogGroupArn"), ctx.account_id),
                    **_bucket_fields(trail.get("S3BucketName"), inventory),
                    **_kms_fields(trail.get("KmsKeyId"), ctx.account_id),
                    **_listing_fields(trail.get("S3BucketName"), listing_code),
                }
                for trail in listed
            ]
            if self._observe_trails is not None:
                self._observe_trails(ctx, region, descriptions)
            yield _build_entry(
                ctx,
                key=TRAIL_DESCRIPTIONS_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=descriptions,
                api_calls=self.produces[TRAIL_DESCRIPTIONS_KEY],
            )
            yield self._coverage_for_region(ctx, region, listed=listed)

    def _coverage_for_region(
        self, ctx: CollectionContext, region: str, listed: list[dict[str, Any]] | None = None
    ) -> EvidenceEntry:
        api_calls = self.produces[_KEY_COVERAGE]
        trails: list[dict[str, Any]] = []
        inventory, listing_code = self._inventory(ctx)
        try:
            client = ctx.client("cloudtrail", region)
            if listed is None:
                listed = client.describe_trails(includeShadowTrails=True).get("trailList") or []
            for trail in listed:
                trail_arn = str(trail["TrailARN"])
                home_region = str(trail.get("HomeRegion") or region)
                # Shadow trails: status and selectors live in the home region.
                home_client = (
                    client if home_region == region else ctx.client("cloudtrail", home_region)
                )
                status = home_client.get_trail_status(Name=trail_arn)
                selectors = home_client.get_event_selectors(TrailName=trail_arn)
                basic, advanced = _selectors_for_save(
                    {
                        "EventSelectors": selectors.get("EventSelectors"),
                        "AdvancedEventSelectors": selectors.get("AdvancedEventSelectors"),
                    },
                    ctx.account_id,
                    inventory,
                )
                trails.append(
                    {
                        **_trail_ref(trail_arn, ctx.account_id),
                        **_log_group_fields(trail.get("CloudWatchLogsLogGroupArn"), ctx.account_id),
                        **_listing_fields(trail.get("S3BucketName"), listing_code),
                        "HomeRegion": home_region,
                        "IsMultiRegionTrail": trail.get("IsMultiRegionTrail"),
                        "IncludeGlobalServiceEvents": trail.get("IncludeGlobalServiceEvents"),
                        "IsLogging": status.get("IsLogging"),
                        "EventSelectors": basic,
                        "AdvancedEventSelectors": advanced,
                    }
                )
        except Exception as exc:  # noqa: BLE001 - never partial, whole region entry
            return _failure_entry(
                ctx,
                key=_KEY_COVERAGE,
                region=region,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_COVERAGE,
            region=region,
            status=CollectionStatus.collected,
            data=trails,
            api_calls=api_calls,
        )


TRAIL_PROPERTIES_KEY = "cloudtrail/trail_properties"
_TRAIL_BOOLEANS = ("IsMultiRegionTrail", "IsOrganizationTrail", "LogFileValidationEnabled")


class MalformedTrailResponse(Exception):
    """Raised when a trail listing has no usable ARN."""


def _trail_properties(ctx: CollectionContext, trail: Any) -> dict[str, Any]:
    """Closed field list: no names, log group, bucket name or KMS key identifier."""
    if not isinstance(trail, dict) or not isinstance(trail.get("TrailARN"), str):
        raise MalformedTrailResponse("trail without an ARN")
    row: dict[str, Any] = _trail_ref(trail["TrailARN"], ctx.account_id)
    if isinstance(home := trail.get("HomeRegion"), str):
        row["HomeRegion"] = home
    for field in _TRAIL_BOOLEANS:
        if isinstance(value := trail.get(field), bool):
            row[field] = value
    if isinstance(key := trail.get("KmsKeyId"), str):
        row["KmsEncrypted"] = key != ""
        parts = key.split(":")
        # Only an ARN can name its account; an alias or bare id is left unknown.
        if key and len(parts) >= 6 and parts[0] == "arn":
            row["KmsKeyInAccount"] = parts[4] == ctx.account_id
    return row


class TrailPropertiesCollector(Collector):
    """Scope, organization flag, integrity validation and encryption per trail.

    Reads the same DescribeTrails call as the other CloudTrail collectors, but
    saves only the closed booleans and the home region of each trail.
    """

    service = "cloudtrail"
    scope = "regional"
    produces = {TRAIL_PROPERTIES_KEY: ("cloudtrail:DescribeTrails",)}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        api_calls = self.produces[TRAIL_PROPERTIES_KEY]
        for region in ctx.regions:
            try:
                listed = (
                    ctx.client("cloudtrail", region)
                    .describe_trails(includeShadowTrails=True)
                    .get("trailList")
                    or []
                )
                rows = [_trail_properties(ctx, trail) for trail in listed]
            except Exception as exc:  # noqa: BLE001 - region is declared, never partial
                yield _failure_entry(
                    ctx,
                    key=TRAIL_PROPERTIES_KEY,
                    region=region,
                    api_calls=api_calls,
                    exc=exc,
                    service_disabled=(),
                )
                continue
            yield _build_entry(
                ctx,
                key=TRAIL_PROPERTIES_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=rows,
                api_calls=api_calls,
            )
