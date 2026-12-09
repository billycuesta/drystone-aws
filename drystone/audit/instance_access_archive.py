"""Closed projections for regional Systems Manager and EC2 access observations."""

import re
from collections.abc import Mapping
from datetime import datetime

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

COLLECTOR = "instance_access"
MANAGED = "ssm/managed_instances"
KEY_PAIRS = "ec2/key_pairs"
INVENTORY_KEY_NAMES = "ec2_instance_key_names"
INSTANCE_INFO = "DescribeInstanceInformation"
DESCRIBE_KEYS = "DescribeKeyPairs"
MEMBERS = {INSTANCE_INFO: "InstanceInformationList", DESCRIBE_KEYS: "KeyPairs"}
OPERATIONS = {("ssm", INSTANCE_INFO), ("ec2", DESCRIBE_KEYS)}
PING_STATES = ("Online", "ConnectionLost", "Inactive")
_INSTANCE_ID = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")


def instance_id(value):
    return isinstance(value, str) and _INSTANCE_ID.fullmatch(value) is not None


def key_name(value):
    return isinstance(value, str) and 0 < len(value) <= 255 and value.isprintable()


def identifier(operation):
    return "InstanceId" if operation == INSTANCE_INFO else "KeyName"


def project_page(operation, page):
    if not isinstance(page, Mapping) or "Error" in page:
        raise MalformedNetworkListing
    rows = page.get(MEMBERS[operation])
    if not isinstance(rows, (list, tuple)):
        raise MalformedNetworkListing
    field = identifier(operation)
    validate = instance_id if operation == INSTANCE_INFO else key_name
    projected = []
    for row in rows:
        if not isinstance(row, Mapping) or not validate(value := row.get(field)):
            raise MalformedNetworkListing
        clean = {field: value}
        if operation == INSTANCE_INFO:
            if (ping := row.get("PingStatus")) in PING_STATES:
                clean["PingStatus"] = ping
        elif (
            isinstance(created := row.get("CreateTime"), datetime)
            and created.utcoffset() is not None
        ):
            clean["CreateTime"] = created
        projected.append(clean)
    if "NextToken" in page:
        token = page["NextToken"]
        if operation != INSTANCE_INFO or not isinstance(token, str) or not token:
            raise MalformedNetworkListing
    return projected


def project_archive(operation, *, response, error, http_status):
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    try:
        rows = project_page(operation, response)
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    # Neither tokens, request/response metadata nor unrelated error text are retained.
    return {}, {MEMBERS[operation]: rows}, None, "success"
