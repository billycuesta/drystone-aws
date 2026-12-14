"""Item 9.3: integrity validation, encryption and deletion protection of trail stores.

From saved configuration only. Integrity validation and KMS encryption come from the saved
trail properties. Bucket protection (versioning, MFA delete, Object Lock) comes from the
phase 5 trail destination review, read only for buckets in the saved inventory. A bucket
outside the inventory is classed as such and its protection stays unknown: a declared limit,
never a finding. Absent MFA delete means it was never enabled, because S3 returns that element
only once MFA delete has been configured.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from drystone.facts import log_trails as trails
from drystone.project.snapshots import RegionalCaptureEvidence

ITEM = "9.3"
CATEGORY = "trail_store_unprotected"
UNKNOWN = "unknown"
NOT_APPLICABLE = "not_applicable"
READABLE = ("collected", "collected_empty")


@dataclass(frozen=True)
class Protection:
    trail: trails.Trail
    integrity: str
    encryption: str
    versioning: str
    mfa_delete: str
    object_lock: str
    deletion: str
    sources: tuple[RegionalCaptureEvidence, ...] = ()

    @property
    def proposal(self) -> bool:
        return (
            self.trail.destination == "own"
            and self.integrity == "disabled"
            and self.deletion == "unprotected"
        )


@dataclass(frozen=True)
class ProtectionReview:
    rows: tuple[Protection, ...]
    gaps: tuple[tuple[str, str, str], ...]
    complete: bool

    def proposals(self) -> tuple[Protection, ...]:
        """Provable gaps only, and only on complete regional and inventory evidence."""
        if not self.complete:
            return ()
        return tuple(row for row in self.rows if row.proposal)


def _flag(value, on, off):
    return {True: on, False: off}.get(value, UNKNOWN) if isinstance(value, bool) else UNKNOWN


def _encryption(prop: Mapping) -> str:
    if prop.get("KmsEncrypted") is False:
        return "no_kms"
    if prop.get("KmsEncrypted") is True:
        return _flag(prop.get("KmsKeyInAccount"), "kms_in_account", "kms_other")
    return UNKNOWN


def _versioning(read: Mapping) -> str:
    status = read.get("status")
    if status == "not reported":
        return "not_reported"
    if status != "readable":
        return UNKNOWN
    return {"Enabled": "enabled", "Suspended": "suspended"}.get(read.get("value"), UNKNOWN)


def _mfa(read: Mapping) -> str:
    status = read.get("status")
    if status == "not reported":
        return "not_enabled"
    if status != "readable":
        return UNKNOWN
    return {"Enabled": "enabled", "Disabled": "not_enabled"}.get(read.get("value"), UNKNOWN)


def _lock(read: Mapping) -> str:
    status = read.get("status")
    if status == "verified absence":
        return "disabled"
    if status != "readable":
        return UNKNOWN
    value = read.get("value")
    if isinstance(value, Mapping) and value.get("ObjectLockEnabled") == "Enabled":
        return "enabled"
    return UNKNOWN


def _deletion(lock: str, mfa: str) -> str:
    if lock == "enabled" or mfa == "enabled":
        return "protected"
    if lock == "disabled" and mfa == "not_enabled":
        return "unprotected"
    return UNKNOWN


def _store(trail: trails.Trail, bucket: Mapping | None):
    if trail.destination == "none":
        return (NOT_APPLICABLE,) * 4
    if trail.destination != "own" or bucket is None or bucket.get("status") != "readable":
        return (UNKNOWN,) * 4
    restrictions = bucket.get("restrictions")
    if not isinstance(restrictions, Mapping):
        return (UNKNOWN,) * 4
    versioning = _versioning(restrictions.get("versioning") or {})
    mfa = _mfa(restrictions.get("mfa_delete") or {})
    lock = _lock(restrictions.get("object_lock") or {})
    return versioning, mfa, lock, _deletion(lock, mfa)


def protection_review(review: trails.TrailReview, sources, destinations, bucket_source):
    """Protection per trail: the 9.1 review, saved properties and the trail destination review."""
    props: dict[str, Mapping] = {}
    for (key, _region), source in sorted(sources.items()):
        if key != trails.PROPERTIES:
            continue
        for row in trails._rows(source) or []:
            arn = trails.trail_key(row)
            if arn is not None:
                props.setdefault(arn, row)
    names = {}
    for row in destinations.get("trails", []):
        if isinstance(row, Mapping) and isinstance(row.get("bucket"), str):
            names.setdefault(row["trail"], row["bucket"])
    buckets = {
        row["bucket"]: row
        for row in destinations.get("buckets", [])
        if isinstance(row, Mapping) and isinstance(row.get("bucket"), str)
    }
    rows = []
    for trail in review.trails:
        prop = props.get(trail.arn, {})
        bucket = buckets.get(names.get(trail.arn, ""))
        versioning, mfa, lock, deletion = _store(trail, bucket)
        cited = tuple(
            source
            for source in (
                *trail.sources,
                *(s for (k, _), s in sorted(sources.items()) if k == trails.PROPERTIES),
                bucket_source,
            )
            if source is not None
        )
        rows.append(
            Protection(
                trail=trail,
                integrity=_flag(prop.get("LogFileValidationEnabled"), "enabled", "disabled"),
                encryption=_encryption(prop),
                versioning=versioning,
                mfa_delete=mfa,
                object_lock=lock,
                deletion=deletion,
                sources=cited,
            )
        )
    complete = review.complete and bucket_source is not None and bucket_source.status in READABLE
    return ProtectionReview(tuple(rows), review.gaps, complete)
