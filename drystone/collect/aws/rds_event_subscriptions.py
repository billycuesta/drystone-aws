"""Privacy-minimized RDS service event subscriptions per confirmed region."""

import hashlib
import re
from collections.abc import Iterable, Mapping

from drystone.collect.aws.topic_subscriptions import _failure_entry
from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.core.evidence import CollectionStatus, EvidenceEntry

KEY = "rds/event_subscriptions"
_ARN = re.compile(r"arn:[a-z0-9-]+:sns:([a-z0-9-]+):(\d{12}):[^\s]+")
_TYPES = {
    "db-instance",
    "db-cluster",
    "db-parameter-group",
    "db-security-group",
    "db-snapshot",
    "db-cluster-snapshot",
}


def topic_token(arn: str) -> str:
    """Opaque link to the SNS inventory; the topic name never enters saved evidence."""
    return hashlib.sha256(arn.encode()).hexdigest()


def _rows(ctx, region):
    client = ctx.client("rds", region)
    raw = []
    marker = None
    seen = set()
    while True:
        params = {"Marker": marker} if marker else {}
        page = client.describe_event_subscriptions(**params)
        if not isinstance(page, Mapping) or not isinstance(
            page.get("EventSubscriptionsList"), list
        ):
            raise ValueError("MalformedEventSubscriptions")
        raw.extend(page["EventSubscriptionsList"])
        marker = page.get("Marker")
        if not marker:
            break
        if not isinstance(marker, str) or marker in seen:
            raise ValueError("MalformedEventSubscriptions")
        seen.add(marker)
    rows = []
    for row in raw:
        if not isinstance(row, Mapping):
            raise ValueError("MalformedEventSubscriptions")
        arn = row.get("SnsTopicArn")
        match = _ARN.fullmatch(arn) if isinstance(arn, str) else None
        if not match or match.group(1) != region:
            raise ValueError("MalformedEventSubscriptions")
        categories = row.get("EventCategoriesList") or []
        sources = row.get("SourceIdsList") or []
        if not isinstance(categories, list) or not isinstance(sources, list):
            raise ValueError("MalformedEventSubscriptions")
        own = match.group(2) == ctx.account_id
        rows.append(
            {
                "enabled": row.get("Status") == "active" and row.get("Enabled") is not False,
                "categories": sorted(
                    {
                        c
                        for c in categories
                        if isinstance(c, str) and re.fullmatch(r"[a-z-]{1,40}", c)
                    }
                ),
                "source_type": row.get("SourceType")
                if row.get("SourceType") in _TYPES
                else "other",
                "source_count": len(sources),
                "topic": "own" if own else "external",
                **(
                    {"topic_token": topic_token(arn)}
                    if own
                    else {"topic_account_id": match.group(2)}
                ),
            }
        )
    return rows


class RdsEventSubscriptionsCollector(Collector):
    service = "rds_event_subscriptions"
    scope = "regional"
    produces = {KEY: ("rds:DescribeEventSubscriptions",)}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            try:
                rows = _rows(ctx, region)
            except Exception as exc:  # noqa: BLE001 - never retain partial pages or AWS messages
                yield _failure_entry(
                    ctx,
                    key=KEY,
                    region=region,
                    api_calls=self.produces[KEY],
                    exc=exc,
                    service_disabled=(),
                )
                continue
            yield _build_entry(
                ctx,
                key=KEY,
                region=region,
                status=CollectionStatus.collected,
                data=rows,
                api_calls=self.produces[KEY],
            )
