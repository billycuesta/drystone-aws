"""Closed projection for Macie job metadata and aggregate finding counts.

Job names, scopes, bucket lists, object keys, samples and finding bodies are never kept.
"""

import re
from collections.abc import Mapping

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.s3_destination_archive import bucket_name

COLLECTOR = "macie_discovery"
JOBS = "macie2/classification_jobs"
STATS = "macie2/finding_statistics"
LIST_JOBS = "ListClassificationJobs"
GET_STATS = "GetFindingStatistics"
JOBS_ACTION = f"macie2:{LIST_JOBS}"
STATS_ACTION = f"macie2:{GET_STATS}"
OPERATIONS = (LIST_JOBS, GET_STATS)
GROUPS = {
    "type": "ByType",
    "severity.description": "BySeverity",
    "resourcesAffected.s3Bucket.name": "ByBucket",
}
JOB_STATUSES = ("RUNNING", "PAUSED", "CANCELLED", "COMPLETE", "IDLE", "USER_PAUSED")
JOB_TYPES = ("ONE_TIME", "SCHEDULED")
SEVERITIES = ("Low", "Medium", "High")
MAX_COUNT = 2**31 - 1
JOB_ID = re.compile(r"[0-9a-f]{32}")
# Closed set of documented Macie finding types; an unknown type is never saved or shown.
FINDING_TYPES = frozenset(
    {
        "SensitiveData:S3Object/Credentials",
        "SensitiveData:S3Object/CustomIdentifier",
        "SensitiveData:S3Object/Financial",
        "SensitiveData:S3Object/Multiple",
        "SensitiveData:S3Object/Personal",
        "Policy:IAMUser/S3BlockPublicAccessDisabled",
        "Policy:IAMUser/S3BucketEncryptionDisabled",
        "Policy:IAMUser/S3BucketPublic",
        "Policy:IAMUser/S3BucketReplicatedExternally",
        "Policy:IAMUser/S3BucketSharedExternally",
        "Policy:IAMUser/S3BucketSharedWithCloudFront",
    }
)
CREATED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z")


class MalformedMacieResponse(ValueError):
    """The Macie response cannot be used as complete evidence."""


def valid_key(group, value):
    if group == "type":
        return isinstance(value, str) and value in FINDING_TYPES
    if group == "severity.description":
        return value in SEVERITIES
    return bucket_name(value) is not None


def _timestamp(value):
    if hasattr(value, "strftime"):
        value = value.strftime("%Y-%m-%dT%H:%M:%SZ")
    return value if isinstance(value, str) and CREATED_AT.fullmatch(value) else None


def project_jobs(page):
    if not isinstance(page, Mapping) or "Error" in page:
        raise MalformedMacieResponse
    items, token = page.get("items"), page.get("nextToken")
    if not isinstance(items, (list, tuple)) or (
        "nextToken" in page and (not isinstance(token, str) or not token)
    ):
        raise MalformedMacieResponse
    rows = []
    for item in items:
        if not isinstance(item, Mapping):
            raise MalformedMacieResponse
        job_id, status, kind = item.get("jobId"), item.get("jobStatus"), item.get("jobType")
        if (
            not isinstance(job_id, str)
            or not JOB_ID.fullmatch(job_id)
            or status not in JOB_STATUSES
            or kind not in JOB_TYPES
        ):
            raise MalformedMacieResponse
        row = {"JobId": job_id, "JobStatus": status, "JobType": kind}
        if (created := _timestamp(item.get("createdAt"))) is not None:
            row["CreatedAt"] = created
        error = item.get("lastRunErrorStatus")
        code = error.get("code") if isinstance(error, Mapping) else None
        if code in ("NONE", "ERROR"):
            row["LastRunError"] = code == "ERROR"
        rows.append(row)
    return rows, token


def project_counts(group, response):
    if group not in GROUPS or not isinstance(response, Mapping) or "Error" in response:
        raise MalformedMacieResponse
    items = response.get("countsByGroup")
    if not isinstance(items, (list, tuple)):
        raise MalformedMacieResponse
    rows, seen = [], set()
    for item in items:
        key = item.get("groupKey") if isinstance(item, Mapping) else None
        count = item.get("count") if isinstance(item, Mapping) else None
        if (
            not valid_key(group, key)
            or key in seen
            or type(count) is not int
            or not 0 <= count <= MAX_COUNT
        ):
            raise MalformedMacieResponse
        seen.add(key)
        rows.append({"Key": key, "Count": count})
    return sorted(rows, key=lambda row: row["Key"])


def project_archive(operation, *, params, response, error, http_status):
    group = (params or {}).get("groupBy")
    fields = {"groupBy": group} if operation == GET_STATS and group in GROUPS else {}
    if error is not None or (type(http_status) is int and http_status >= 400):
        return fields, None, {"code": aws_error_code((error or {}).get("code"))}, "error"
    try:
        if operation == LIST_JOBS:
            rows, _ = project_jobs(response)
            return fields, {"items": rows}, None, "success"
        rows = project_counts(group, response)
        return fields, {"countsByGroup": rows}, None, "success"
    except MalformedMacieResponse:
        return fields, None, None, "partial"
