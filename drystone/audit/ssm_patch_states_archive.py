"""Closed raw-archive projection for SSM patch-state reads: no tokens, no extra fields."""

from collections.abc import Mapping
from datetime import datetime

from drystone.audit import instance_access_archive as instances
from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.instance_access_archive import INSTANCE_INFO
from drystone.audit.network_path_archive import MalformedNetworkListing

COLLECTOR = "ssm_patch_states"
LISTING = "DescribeInstanceInformation"
PATCH_STATES = "DescribeInstancePatchStates"
OPERATIONS = {("ssm", LISTING), ("ssm", PATCH_STATES)}
COUNTS = (
    "InstalledCount",
    "MissingCount",
    "FailedCount",
    "InstalledPendingRebootCount",
    "AvailableSecurityUpdateCount",
)
TEXT = ("Operation", "PatchGroup", "BaselineId")


def clean_state(row):
    """Keep only the patch-state fields the 6.6 fact and its citations need."""
    if not isinstance(row, Mapping) or not instances.instance_id(value := row.get("InstanceId")):
        raise MalformedNetworkListing
    clean = {"InstanceId": value}
    for field in COUNTS:
        if type(row.get(field)) is int:
            clean[field] = row[field]
    for field in TEXT:
        if isinstance(row.get(field), str) and row[field]:
            clean[field] = row[field]
    if isinstance(ended := row.get("OperationEndTime"), datetime) and ended.utcoffset() is not None:
        clean["OperationEndTime"] = ended
    return clean


def project_archive(service, operation, *, params, response, error, http_status):
    if operation == LISTING:
        return instances.project_archive(
            INSTANCE_INFO, response=response, error=error, http_status=http_status
        )
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    rows = response.get("InstancePatchStates") if isinstance(response, Mapping) else None
    if not isinstance(rows, list):
        return {}, None, None, "partial"
    try:
        states = [clean_state(row) for row in rows]
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    return {}, {"InstancePatchStates": states}, None, "success"
