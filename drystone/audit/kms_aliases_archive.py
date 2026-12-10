"""Closed projection for ListAliases; never archive paging cursors or AWS error text."""

import re
from collections.abc import Mapping

from drystone.audit.data_access_archive import aws_error_code

COLLECTOR = "kms_aliases"
ALIASES = "kms/aliases"
ACTION = "kms:ListAliases"
OPERATION = "ListAliases"
_KEY_PATTERN = r"(?:[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}|mrk-[a-fA-F0-9]{32})"
_ALIAS_PATTERN = r"alias/[A-Za-z0-9/_-]{1,250}"
_KEY_ID = re.compile(_KEY_PATTERN)
_ALIAS = re.compile(_ALIAS_PATTERN)
KMS_ARN = re.compile(
    rf"arn:(aws(?:-[a-z0-9-]{{1,32}})?):kms:([a-z0-9-]{{1,32}}):([0-9]{{12}}):"
    rf"(key/{_KEY_PATTERN}|{_ALIAS_PATTERN})"
)


class MalformedAliasPage(ValueError):
    pass


def key_id(value):
    return isinstance(value, str) and bool(_KEY_ID.fullmatch(value))


def alias_name(value):
    return isinstance(value, str) and bool(_ALIAS.fullmatch(value))


def project_aliases(page):
    if not isinstance(page, Mapping) or "Error" in page:
        raise MalformedAliasPage
    rows, truncated, marker = (
        page.get("Aliases"),
        page.get("Truncated", False),
        page.get("NextMarker"),
    )
    if (
        not isinstance(rows, (list, tuple))
        or type(truncated) is not bool
        or (truncated and (not isinstance(marker, str) or not marker))
        or (not truncated and "NextMarker" in page)
    ):
        raise MalformedAliasPage
    projected = []
    seen = set()
    for row in rows:
        # The alias name is the row identity, not an optional setting.
        if (
            not isinstance(row, Mapping)
            or not alias_name(name := row.get("AliasName"))
            or name in seen
        ):
            raise MalformedAliasPage
        seen.add(name)
        fields = {"AliasName": name}
        if key_id(target := row.get("TargetKeyId")):
            fields["TargetKeyId"] = target
        projected.append(fields)
    return projected, marker


def project_archive(*, response, error, http_status):
    if error is not None or (type(http_status) is int and http_status >= 400):
        return {}, None, {"code": aws_error_code((error or {}).get("code"))}, "error"
    try:
        rows, _ = project_aliases(response)
    except MalformedAliasPage:
        return {}, None, None, "partial"
    return {}, {"Aliases": rows}, None, "success"
