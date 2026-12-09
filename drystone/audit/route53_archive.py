"""Allowlist hosted zone metadata and alias, CNAME and NS record data."""

from collections.abc import Mapping

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

COLLECTOR = "route53_records"
ZONES = "route53/hosted_zones"
LIST_ZONES = "ListHostedZones"
LIST_RECORDS = "ListResourceRecordSets"
OPERATIONS = frozenset((COLLECTOR, "route53", op) for op in (LIST_ZONES, LIST_RECORDS))


def _mapping(value):
    if not isinstance(value, Mapping) or "Error" in value:
        raise MalformedNetworkListing
    return value


def _text(value):
    if not isinstance(value, str) or not value:
        raise MalformedNetworkListing
    return value


def _array(value):
    if not isinstance(value, list):
        raise MalformedNetworkListing
    return value


def _zone(row):
    private = _mapping(row.get("Config", {})).get("PrivateZone", False)
    if type(private) is not bool:
        raise MalformedNetworkListing
    return {
        "Id": _text(row.get("Id")),
        "Name": _text(row.get("Name")),
        "Config": {"PrivateZone": private},
    }


# Alias is not a DNS type: Route 53 represents it as an AliasTarget on a record.
# Limit the types as well, so unexpected shapes cannot archive TXT or other values.
_ALIAS_TYPES = frozenset({"A", "AAAA", "CNAME"})


def _record(row):
    kind = _text(row.get("Type"))
    if kind in _ALIAS_TYPES and "AliasTarget" in row:
        alias = _mapping(row["AliasTarget"])
        return {
            "Name": _text(row.get("Name")),
            "Type": kind,
            "AliasTarget": {key: _text(alias.get(key)) for key in ("DNSName", "HostedZoneId")},
        }
    if kind in ("NS", "CNAME"):
        values = _array(row.get("ResourceRecords"))
        if not values or (kind == "CNAME" and len(values) != 1):
            raise MalformedNetworkListing
        return {
            "Name": _text(row.get("Name")),
            "Type": kind,
            "ResourceRecords": [{"Value": _text(_mapping(value).get("Value"))} for value in values],
        }
    return None


def project_page(operation, page):
    """Return the projected rows and an in-memory-only pagination cursor."""
    page = _mapping(page)
    truncated = page.get("IsTruncated")
    if type(truncated) is not bool:
        raise MalformedNetworkListing
    if operation == LIST_ZONES:
        member, project = "HostedZones", _zone
        selectors = (("NextMarker", "Marker"),)
    else:
        member, project = "ResourceRecordSets", _record
        selectors = (("NextRecordName", "StartRecordName"), ("NextRecordType", "StartRecordType"))
        if "NextRecordIdentifier" in page:
            selectors += (("NextRecordIdentifier", "StartRecordIdentifier"),)
    token = {dest: _text(page.get(src)) for src, dest in selectors} if truncated else {}
    rows = [project(_mapping(row)) for row in _array(page.get(member))]
    return {member: [row for row in rows if row is not None], "IsTruncated": truncated}, token


def project_archive(operation, *, params, response, error, http_status):
    # Record cursors can include excluded record names, types and routing identifiers.
    zone = (params or {}).get("HostedZoneId")
    params = {"HostedZoneId": zone} if operation == LIST_RECORDS and isinstance(zone, str) else {}
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": aws_error_code(code)}, "error"
    try:
        projected, _ = project_page(operation, response)
    except MalformedNetworkListing:
        return params, None, None, "partial"
    return params, projected, None, "success"
