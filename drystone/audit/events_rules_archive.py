"""Closed raw-archive projection for EventBridge bus, rule and target reads.

Buses keep only Name and Arn. Rules keep only Name, Arn, State, EventBusName, EventPattern
and ScheduleExpression; targets keep only Id and Arn. Bus policies, descriptions, role ARNs,
target inputs and pagination tokens are never archived.
"""

from collections.abc import Mapping

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.network_path_archive import MalformedNetworkListing

COLLECTOR = "events"
LIST_BUSES = "ListEventBuses"
LIST_RULES = "ListRules"
LIST_TARGETS = "ListTargetsByRule"
OPERATIONS = frozenset({("events", LIST_BUSES), ("events", LIST_RULES), ("events", LIST_TARGETS)})
BUS_FIELDS = ("Name", "Arn")
RULE_FIELDS = ("Name", "Arn", "State", "EventBusName", "EventPattern", "ScheduleExpression")
TARGET_FIELDS = ("Id", "Arn")


def _rows(response, member):
    if not isinstance(response, Mapping):
        raise MalformedNetworkListing
    rows = response.get(member) or []
    if not isinstance(rows, list):
        raise MalformedNetworkListing
    return rows


def _named_row(row, fields):
    if not isinstance(row, Mapping) or not isinstance(row.get("Name"), str):
        raise MalformedNetworkListing
    return {field: row[field] for field in fields if isinstance(row.get(field), str)}


def _target(row):
    if not isinstance(row, Mapping):
        raise MalformedNetworkListing
    return {field: row[field] for field in TARGET_FIELDS if isinstance(row.get(field), str)}


def project_archive(service, operation, *, params, response, error, http_status):
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    try:
        if operation == LIST_BUSES:
            buses = [_named_row(row, BUS_FIELDS) for row in _rows(response, "EventBuses")]
            return {}, {"EventBuses": buses}, None, "success"
        if operation == LIST_RULES:
            rules = [_named_row(row, RULE_FIELDS) for row in _rows(response, "Rules")]
            return {}, {"Rules": rules}, None, "success"
        rule = params.get("Rule") if isinstance(params, Mapping) else None
        targets = [_target(row) for row in _rows(response, "Targets")]
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    kept = {"Rule": rule} if isinstance(rule, str) else {}
    return kept, {"Targets": targets}, None, "success"
