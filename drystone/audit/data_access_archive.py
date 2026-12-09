"""Allowlist shared by metadata-only data access collectors and raw recording."""

import json
import re
from collections.abc import Mapping
from datetime import datetime

PARAMETERS_KEY = "ssm/parameters"
TABLE_POLICIES_KEY = "dynamodb/resource_policies"
INSTANCE_AUTH_KEY = "rds/instance_iam_authentication"
CLUSTER_AUTH_KEY = "rds/cluster_iam_authentication"

PARAMETERS = "DescribeParameters"
TABLES = "ListTables"
POLICY = "GetResourcePolicy"
INSTANCES = "DescribeDBInstances"
CLUSTERS = "DescribeDBClusters"
IAM_AUTH = "IAMDatabaseAuthenticationEnabled"
PARAMETER_FIELDS = ("Name", "Type", "KeyId", "Tier", "LastModifiedDate")
DATABASE_FIELDS = {
    INSTANCES: ("DBInstances", "DBInstanceIdentifier"),
    CLUSTERS: ("DBClusters", "DBClusterIdentifier"),
}
OPERATIONS = {
    "ssm": {PARAMETERS},
    "dynamodb": {TABLES, POLICY},
    "rds": set(DATABASE_FIELDS),
}
LIST_FIELDS = {
    PARAMETERS: "Parameters",
    TABLES: "TableNames",
    **{op: field for op, (field, _) in DATABASE_FIELDS.items()},
}
_TABLE_NAME = r"[A-Za-z0-9_.-]{3,255}"
_TABLE = re.compile(_TABLE_NAME)
_TABLE_ARN = re.compile(
    rf"arn:aws(?:-[a-z0-9-]+)?:dynamodb:[a-z0-9-]+:[0-9]{{12}}:table/{_TABLE_NAME}"
)
_ABSENT = "PolicyNotFoundException"
_ERROR_CODES = {
    _ABSENT,
    "AccessDenied",
    "AccessDeniedException",
    "AuthorizationError",
    "UnauthorizedOperation",
    "ResourceNotFoundException",
    "OptInRequired",
    "SubscriptionRequiredException",
    "Throttling",
    "ThrottlingException",
    "InternalServerError",
    "InternalServerErrorException",
    "EndpointConnectionError",
    "ConnectionClosedError",
    "ReadTimeoutError",
    "ConnectTimeoutError",
    "ExpiredTokenException",
}


def aws_error_code(value):
    return value if isinstance(value, str) and value in _ERROR_CODES else "DataAccessRequestFailed"


def policy_error(code):
    code = aws_error_code(code)
    if code == _ABSENT:
        return {"status": "verified absence"}
    return {"status": "unreadable", "error_code": code}


def archive_params(operation, params):
    arn = (params or {}).get("ResourceArn") if operation == POLICY else None
    return {"ResourceArn": arn} if isinstance(arn, str) and _TABLE_ARN.fullmatch(arn) else {}


def _project_row(operation, row):
    if operation == TABLES:
        return row if isinstance(row, str) and _TABLE.fullmatch(row) else None
    if not isinstance(row, Mapping):
        return None
    if operation == PARAMETERS:
        if not isinstance(row.get("Name"), str) or not row["Name"]:
            return None
        if row.get("Type") not in ("String", "StringList", "SecureString"):
            return None
        return {
            field: row[field]
            for field in PARAMETER_FIELDS
            if isinstance(row.get(field), datetime if field == "LastModifiedDate" else str)
        }
    _, identifier = DATABASE_FIELDS[operation]
    if not isinstance(name := row.get(identifier), str) or not name:
        return None
    flag = row.get(IAM_AUTH)
    return {identifier: name, **({IAM_AUTH: flag} if type(flag) is bool else {})}


def project_read(operation, response):
    """Return the read status and the allowlisted fields, never a raw fallback."""
    if not isinstance(response, Mapping):
        return "malformed", {}
    if operation == POLICY:
        raw = response.get("Policy")
        try:
            document = json.loads(raw) if isinstance(raw, str) else None
        except (ValueError, RecursionError):
            document = None
        if isinstance(document, dict) and isinstance(document.get("Statement"), (dict, list)):
            return "readable", {"Policy": document}
        return "malformed", {}
    field = LIST_FIELDS[operation]
    rows = response.get(field)
    if not isinstance(rows, list):
        return "malformed", {}
    projected = [_project_row(operation, row) for row in rows]
    if any(row is None for row in projected):
        return "malformed", {}
    partial = operation in DATABASE_FIELDS and any(IAM_AUTH not in row for row in projected)
    return ("partial" if partial else "readable"), {field: projected}
