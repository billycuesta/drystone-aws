"""Allowlist access-point metadata; never archive the policy document."""

import re
from collections.abc import Mapping

from drystone.audit.public_storage_archive import LIST_POINTS, is_account
from drystone.audit.s3_destination_archive import bucket_name

KEY = "s3/access_point_sharing"
COLLECTOR = "s3_access_point_sharing"
POLICY = "GetAccessPointPolicy"
ACTIONS = ("s3:ListAccessPoints", "s3:GetAccessPointPolicy")
ABSENT = "NoSuchAccessPointPolicy"


class MalformedAccessPointResponse(ValueError):
    """The access-point capture cannot be used as complete evidence."""


def point_name(value):
    return isinstance(value, str) and re.fullmatch(r"[a-z0-9-]{3,63}", value) is not None


def project_listing(response):
    rows = response.get("AccessPointList") if isinstance(response, Mapping) else None
    if not isinstance(rows, list) or "Error" in response:
        raise MalformedAccessPointResponse
    result = []
    for row in rows:
        if (
            not isinstance(row, Mapping)
            or not point_name(row.get("Name"))
            or not bucket_name(row.get("Bucket"))
        ):
            raise MalformedAccessPointResponse
        record = {key: row[key] for key in ("Name", "Bucket")}
        if is_account(row.get("BucketAccountId")):
            record["BucketAccountId"] = row["BucketAccountId"]
        result.append(record)
    token = response.get("NextToken")
    if "NextToken" in response and (not isinstance(token, str) or not token):
        raise MalformedAccessPointResponse
    return result, token


def project_archive(operation, *, params, response, error, http_status):
    params = params or {}
    fields = {
        key: params[key]
        for key, valid in (("AccountId", is_account), ("Name", point_name))
        if valid(params.get(key))
    }
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        if operation == POLICY and code == ABSENT and http_status == 404:
            return fields, {"PolicyPresent": False}, None, "success"
        code = (
            code
            if code in ("AccessDenied", "Forbidden", "NoSuchAccessPoint")
            else "AccessPointReadFailed"
        )
        return fields, None, {"code": code}, "error"
    try:
        if operation == LIST_POINTS:
            rows, _ = project_listing(response)
            return fields, {"AccessPointList": rows}, None, "success"
        if isinstance(response, Mapping) and isinstance(response.get("Policy"), str):
            return fields, {"PolicyPresent": True}, None, "success"
    except MalformedAccessPointResponse:
        pass
    return fields, None, None, "partial"
