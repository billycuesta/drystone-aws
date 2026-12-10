"""Closed projection for bucket replication evidence and HTTP archives."""

import re
from collections.abc import Mapping

from drystone.audit.public_storage_archive import is_account
from drystone.audit.s3_destination_archive import (
    LIST_BUCKETS,
    LOCATION,
    archive_params,
    bucket_name,
    project_read,
)

KEY = "s3/bucket_replication"
COLLECTOR = "s3_bucket_replication"
REPLICATION = "GetBucketReplication"
ACTIONS = ("s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetReplicationConfiguration")
OPERATIONS = frozenset({LIST_BUCKETS, LOCATION, REPLICATION})
ABSENT = "ReplicationConfigurationNotFoundError"


class MalformedReplicationResponse(ValueError):
    """The response cannot serve as complete replication evidence."""


def destination_bucket(value):
    match = (
        re.fullmatch(r"arn:(aws(?:-[a-z0-9-]{1,32})?):s3:::(.+)", value)
        if isinstance(value, str)
        else None
    )
    if match and (name := bucket_name(match[2])):
        return match[1], name
    return None


def project_response(operation, response):
    if not isinstance(response, Mapping) or "Error" in response:
        raise MalformedReplicationResponse
    if operation in (LIST_BUCKETS, LOCATION):
        status, data = project_read(operation, response)
        if status != "readable":
            raise MalformedReplicationResponse
        if (
            operation == LIST_BUCKETS
            and "ContinuationToken" in response
            and not (
                isinstance(response["ContinuationToken"], str) and response["ContinuationToken"]
            )
        ):
            raise MalformedReplicationResponse
        return data
    config = response.get("ReplicationConfiguration")
    rules = config.get("Rules") if isinstance(config, Mapping) else None
    if not isinstance(rules, list) or not rules:
        raise MalformedReplicationResponse
    rows = []
    for rule in rules:
        target = rule.get("Destination") if isinstance(rule, Mapping) else None
        if not isinstance(target, Mapping) or not destination_bucket(target.get("Bucket")):
            raise MalformedReplicationResponse
        state = rule.get("Status")
        if state not in ("Enabled", "Disabled"):
            raise MalformedReplicationResponse
        row = {"Status": state, "Bucket": target["Bucket"]}
        if is_account(target.get("Account")):
            row["Account"] = target["Account"]
        rows.append(row)
    return {"Rules": rows}


def safe_code(code):
    return (
        code
        if code
        in (ABSENT, "AccessDenied", "Forbidden", "NoSuchBucket", "MalformedReplicationResponse")
        else "ReplicationReadFailed"
    )


def project_archive(operation, *, params, response, error, http_status):
    params = archive_params(params)
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        if operation == REPLICATION and code == ABSENT and http_status == 404:
            return params, {"Rules": []}, None, "success"
        return params, None, {"code": safe_code(code)}, "error"
    try:
        return params, project_response(operation, response), None, "success"
    except MalformedReplicationResponse:
        return params, None, None, "partial"
