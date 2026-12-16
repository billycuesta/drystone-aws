"""EventBridge rules and target identifiers on all event buses in each region.

Evidence key `events/rules` covers default, custom and partner buses. Saved per
rule: Name, Arn, State, EventBusName, EventPattern (the string as AWS returns it),
ScheduleExpression and Targets reduced to {Id, Arn}. Bus policies, descriptions
and all other target fields (including Input and InputTransformer) are never saved.
A failed or malformed listing makes the whole region an error: partial rules are
never stored as collected.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from drystone.audit.events_rules_archive import COLLECTOR
from drystone.collect.aws.topic_subscriptions import _failure_entry
from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.core.evidence import CollectionStatus, EvidenceEntry

EVENTS_KEY = "events/rules"


class MalformedRules(Exception):
    """Raised when a bus, rule or target listing is not a usable inventory."""


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _page_rows(page: Any, result_key: str) -> list[Any]:
    rows = page.get(result_key, []) if isinstance(page, Mapping) else None
    if not isinstance(rows, list):
        raise MalformedRules(f"{result_key} is not a list")
    return rows


def _bus_names(client: Any) -> Iterable[str]:
    # Botocore does not model a paginator for ListEventBuses.
    params: dict[str, str] = {}
    seen_tokens: set[str] = set()
    while True:
        page = client.list_event_buses(**params)
        for row in _page_rows(page, "EventBuses"):
            name = _text(row.get("Name")) if isinstance(row, Mapping) else None
            if not name:
                raise MalformedRules("event bus without a name")
            yield name
        token = page.get("NextToken")
        if token is None or token == "":
            return
        if not isinstance(token, str) or token in seen_tokens:
            raise MalformedRules("invalid or repeated event bus pagination token")
        seen_tokens.add(token)
        params["NextToken"] = token


def _targets(client: Any, bus: str, rule: str) -> list[dict[str, str | None]]:
    targets = []
    paginator = client.get_paginator("list_targets_by_rule")
    for page in paginator.paginate(Rule=rule, EventBusName=bus):
        for row in _page_rows(page, "Targets"):
            if not isinstance(row, Mapping):
                raise MalformedRules("target row is not a mapping")
            targets.append({"Id": _text(row.get("Id")), "Arn": _text(row.get("Arn"))})
    return targets


def _bus_rules(client: Any, bus: str) -> Iterable[dict[str, Any]]:
    paginator = client.get_paginator("list_rules")
    for page in paginator.paginate(EventBusName=bus):
        for row in _page_rows(page, "Rules"):
            if not isinstance(row, Mapping) or not isinstance(row.get("Name"), str):
                raise MalformedRules("rule without a name")
            yield {
                "Name": row["Name"],
                "Arn": _text(row.get("Arn")),
                "State": _text(row.get("State")),
                "EventBusName": bus,
                "EventPattern": _text(row.get("EventPattern")),
                "ScheduleExpression": _text(row.get("ScheduleExpression")),
                "Targets": _targets(client, bus, row["Name"]),
            }


class EventRulesCollector(Collector):
    service = COLLECTOR
    scope = "regional"
    produces = {
        EVENTS_KEY: ("events:ListEventBuses", "events:ListRules", "events:ListTargetsByRule")
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        api_calls = self.produces[EVENTS_KEY]
        for region in ctx.regions:
            try:
                client = ctx.client("events", region)
                rows = [rule for bus in _bus_names(client) for rule in _bus_rules(client, bus)]
            except Exception as exc:  # noqa: BLE001 - region is declared, never partial
                yield _failure_entry(
                    ctx,
                    key=EVENTS_KEY,
                    region=region,
                    api_calls=api_calls,
                    exc=exc,
                    service_disabled=(),
                )
                continue
            yield _build_entry(
                ctx,
                key=EVENTS_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=rows,
                api_calls=api_calls,
            )
