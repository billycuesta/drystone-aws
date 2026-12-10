"""Closed projection for log group retention; no log events or opaque metadata."""

import re
from collections.abc import Mapping

from drystone.audit.data_access_archive import aws_error_code

COLLECTOR = "log_retention"
LOG_GROUPS = "logs/log_group_retention"
OPERATION = "DescribeLogGroups"
ACTION = f"logs:{OPERATION}"
_NAME = re.compile(r"[A-Za-z0-9._/#-]{1,512}")


class MalformedLogGroupPage(ValueError):
    pass


def log_group_name(value):
    return isinstance(value, str) and bool(_NAME.fullmatch(value))


def project_log_groups(page):
    if not isinstance(page, Mapping) or "Error" in page:
        raise MalformedLogGroupPage
    groups, token = page.get("logGroups"), page.get("nextToken")
    if not isinstance(groups, (tuple, list)) or (
        "nextToken" in page and (not isinstance(token, str) or not token)
    ):
        raise MalformedLogGroupPage
    rows, seen = [], set()
    for group in groups:
        if (
            not isinstance(group, Mapping)
            or not log_group_name(name := group.get("logGroupName"))
            or name in seen
        ):
            raise MalformedLogGroupPage
        seen.add(name)
        row = {"LogGroupName": name}
        days = group.get("retentionInDays")
        log_class = group.get("logGroupClass")
        if type(days) is int and 1 <= days <= 3653 and (log_class != "DELIVERY" or days == 1):
            row["RetentionDays"] = days
        elif "retentionInDays" not in group:
            if log_class == "DELIVERY":
                row["RetentionDays"] = (
                    1  # Service-defined delivery buffer, not destination retention.
                )
            elif log_class in ("STANDARD", "INFREQUENT_ACCESS"):
                row["NeverExpires"] = True
        rows.append(row)
    return rows, token


def project_archive(*, response, error, http_status):
    if error is not None or (type(http_status) is int and http_status >= 400):
        return {}, None, {"code": aws_error_code((error or {}).get("code"))}, "error"
    try:
        rows, _ = project_log_groups(response)
    except MalformedLogGroupPage:
        return {}, None, None, "partial"
    return {}, {"logGroups": rows}, None, "success"
