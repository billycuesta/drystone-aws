"""Items 7.12 and 7.13: saved Macie state, job metadata and aggregate finding counts.

Only the closed projections are read. Object keys, samples, job names and finding bodies
never exist in the saved evidence, so they cannot be shown.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.macie_archive import (
    CREATED_AT,
    GROUPS,
    JOB_ID,
    JOB_STATUSES,
    JOB_TYPES,
    JOBS,
    JOBS_ACTION,
    MAX_COUNT,
    STATS,
    STATS_ACTION,
    valid_key,
)
from drystone.facts.data_store_inventory import enabled_region_coverage
from drystone.project.snapshots import RegionalCaptureEvidence

DISCOVERY_ITEM = "7.12"
MISPLACED_ITEM = "7.13"
SESSION = "macie2/session"
SESSION_ACTIONS = ("macie2:GetMacieSession",)
KEYS = (SESSION, JOBS, STATS)
READABLE = ("collected", "collected_empty")
NOT_NEEDED = "not_enabled"
_STATES = {"ENABLED": "enabled", "PAUSED": "paused"}
_GROUP_FIELDS = tuple(GROUPS.values())
_JOB_FIELDS = {"JobId", "JobStatus", "JobType", "CreatedAt", "LastRunError"}


@dataclass(frozen=True)
class Job:
    job_id: str
    job_type: str
    status: str
    created: str | None
    last_run_error: bool | None


@dataclass(frozen=True)
class Counts:
    types: tuple[tuple[str, int], ...]
    severities: tuple[tuple[str, int], ...]
    buckets: tuple[tuple[str, int], ...]

    @property
    def total(self):
        return sum(count for _, count in self.types)

    @property
    def consistent(self):
        return self.total == sum(count for _, count in self.severities)


@dataclass(frozen=True)
class Coverage:
    key: str
    source: RegionalCaptureEvidence
    status: str


@dataclass(frozen=True)
class RegionReview:
    region: str
    state: str  # enabled, paused, not_enabled or unknown
    session: Coverage
    jobs: tuple[Job, ...]
    jobs_coverage: Coverage
    counts: Counts | None
    counts_coverage: Coverage


@dataclass(frozen=True)
class Review:
    scope: Coverage
    regions: tuple[RegionReview, ...]


def _data(source, actions):
    if source.status != "collected":
        return None, source.status
    if source.entry is None or tuple(source.entry.api_calls) != actions:
        return None, "malformed"
    return source.entry.data, "collected"


def _session(source):
    data, status = _data(source, SESSION_ACTIONS)
    if status != "collected":
        return "unknown", status
    if not isinstance(data, Mapping) or data.keys() != {"session"}:
        return "unknown", "malformed"
    session = data["session"]
    if session is None:
        return "not_enabled", "collected"
    state = _STATES.get(session.get("status")) if isinstance(session, Mapping) else None
    return (state, "collected") if state else ("unknown", "malformed")


def _jobs(source):
    data, status = _data(source, (JOBS_ACTION,))
    if status != "collected":
        return (), status
    if not isinstance(data, (list, tuple)):
        return (), "malformed"
    jobs, seen = [], set()
    for row in data:
        if not isinstance(row, Mapping) or not {"JobId", "JobStatus", "JobType"} <= row.keys():
            return (), "malformed"
        job_id, created, error = row["JobId"], row.get("CreatedAt"), row.get("LastRunError")
        if (
            row.keys() - _JOB_FIELDS
            or not isinstance(job_id, str)
            or not JOB_ID.fullmatch(job_id)
            or job_id in seen
            or row["JobStatus"] not in JOB_STATUSES
            or row["JobType"] not in JOB_TYPES
            or (
                created is not None
                and not (isinstance(created, str) and CREATED_AT.fullmatch(created))
            )
            or (error is not None and type(error) is not bool)
        ):
            return (), "malformed"
        seen.add(job_id)
        jobs.append(Job(job_id, row["JobType"], row["JobStatus"], created, error))
    jobs.sort(key=lambda job: job.job_id)
    return tuple(jobs), "collected" if jobs else "collected_empty"


def _counts(source):
    data, status = _data(source, (STATS_ACTION,))
    if status != "collected":
        return None, status
    if not isinstance(data, Mapping) or data.keys() != set(_GROUP_FIELDS):
        return None, "malformed"
    parsed = []
    for group, field in GROUPS.items():
        rows, seen = [], set()
        if not isinstance(data[field], (list, tuple)):
            return None, "malformed"
        for row in data[field]:
            key = row.get("Key") if isinstance(row, Mapping) else None
            count = row.get("Count") if isinstance(row, Mapping) else None
            if (
                not isinstance(row, Mapping)
                or row.keys() != {"Key", "Count"}
                or not valid_key(group, key)
                or key in seen
                or type(count) is not int
                or not 0 <= count <= MAX_COUNT
            ):
                return None, "malformed"
            seen.add(key)
            rows.append((key, count))
        parsed.append(tuple(sorted(rows)))
    counts = Counts(*parsed)
    return counts, "collected" if counts.total else "collected_empty"


def macie_discovery(sources, region_source):
    """Join the saved per-region reads; every missing or invalid source is a coverage gap."""
    captured = {region for _, region in sources}
    enabled, scope_status = enabled_region_coverage(region_source, captured)
    regions = sorted(enabled | captured)

    def get(key, region):
        return sources.get((key, region), RegionalCaptureEvidence(region, "not_collected"))

    rows = []
    for region in regions:
        session_source = get(SESSION, region)
        state, session_status = _session(session_source)
        jobs_source, counts_source = get(JOBS, region), get(STATS, region)
        jobs, jobs_status = _jobs(jobs_source)
        counts, counts_status = _counts(counts_source)
        if state == "not_enabled":
            # Nothing to read where the service is verifiably off; the reads need not exist.
            jobs, jobs_status, counts, counts_status = (), NOT_NEEDED, None, NOT_NEEDED
        rows.append(
            RegionReview(
                region,
                state,
                Coverage(SESSION, session_source, session_status),
                jobs,
                Coverage(JOBS, jobs_source, jobs_status),
                counts,
                Coverage(STATS, counts_source, counts_status),
            )
        )
    return Review(Coverage("inventory/regions", region_source, scope_status), tuple(rows))
