"""Allowlist external-access summaries and omit condition and policy contents."""

from collections.abc import Mapping
from datetime import datetime

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

COLLECTOR = "accessanalyzer_findings"
FINDINGS = "accessanalyzer/findings"
LIST_ANALYZERS = "ListAnalyzers"
LIST_FINDINGS = "ListFindings"
OPERATIONS = frozenset((COLLECTOR, "accessanalyzer", op) for op in (LIST_ANALYZERS, LIST_FINDINGS))


def _text(value):
    if not isinstance(value, str) or not value:
        raise MalformedNetworkListing
    return value


def _analyzer(row):
    return {key: _text(row.get(key)) for key in ("arn", "type", "status")}


def _finding(row):
    result = {key: _text(row.get(key)) for key in ("id", "resourceType", "resourceOwnerAccount")}
    status, updated = row.get("status"), row.get("updatedAt")
    if status not in ("ACTIVE", "ARCHIVED", "RESOLVED") or not isinstance(updated, datetime):
        raise MalformedNetworkListing
    result.update(status=status, updatedAt=updated)
    if "resource" in row:
        result["resource"] = _text(row["resource"])
    if "principal" in row:
        principal = row["principal"]
        if not isinstance(principal, Mapping):
            raise MalformedNetworkListing
        result["principal"] = {_text(key): _text(value) for key, value in principal.items()}
    if "action" in row:
        actions = row["action"]
        if not isinstance(actions, list):
            raise MalformedNetworkListing
        result["action"] = [_text(action) for action in actions]
    if "isPublic" in row:
        if type(row["isPublic"]) is not bool:
            raise MalformedNetworkListing
        result["isPublic"] = row["isPublic"]
    return result


def project_page(operation, page):
    """Return the projected list and a pagination token that is never archived."""
    member, project = {
        LIST_ANALYZERS: ("analyzers", _analyzer),
        LIST_FINDINGS: ("findings", _finding),
    }[operation]
    if not isinstance(page, Mapping) or "Error" in page:
        raise MalformedNetworkListing
    rows = page.get(member)
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        raise MalformedNetworkListing
    token = _text(page["nextToken"]) if "nextToken" in page else None
    return member, [project(row) for row in rows], token


def project_archive(operation, *, params, response, error, http_status):
    arn = (params or {}).get("analyzerArn")
    params = {"analyzerArn": arn} if operation == LIST_FINDINGS and isinstance(arn, str) else {}
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": aws_error_code(code)}, "error"
    try:
        member, rows, _ = project_page(operation, response)
    except MalformedNetworkListing:
        return params, None, None, "partial"
    return params, {member: rows}, None, "success"
