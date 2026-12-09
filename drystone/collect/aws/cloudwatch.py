"""Regional CloudWatch Logs metric filters and CloudWatch metric alarms."""

from collections.abc import Iterable

from drystone.collect.base import (
    CollectionContext,
    Collector,
    _build_entry,
    _failure_entry,
    collect_paginated,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry

FILTERS = "cloudwatch/metric_filters"
ALARMS = "cloudwatch/metric_alarms"


class CloudWatchCollector(Collector):
    service = "cloudwatch"
    scope = "regional"
    produces = {
        FILTERS: ("logs:DescribeLogGroups", "logs:DescribeMetricFilters"),
        ALARMS: ("cloudwatch:DescribeAlarms",),
    }

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            yield self._filters(ctx, region)
            yield collect_paginated(
                ctx,
                key=ALARMS,
                region=region,
                client=ctx.client("cloudwatch", region),
                operation="describe_alarms",
                result_key="MetricAlarms",
                api_calls=self.produces[ALARMS],
            )

    def _filters(self, ctx: CollectionContext, region: str) -> EvidenceEntry:
        calls = self.produces[FILTERS]
        try:
            client = ctx.client("logs", region)
            groups = collect_paginated(
                ctx,
                key=FILTERS,
                region=region,
                client=client,
                operation="describe_log_groups",
                result_key="logGroups",
                api_calls=calls,
            )
            if groups.status is not CollectionStatus.collected:
                return groups
            filters = []
            for group in groups.data:
                name = group["logGroupName"]
                entry = collect_paginated(
                    ctx,
                    key=FILTERS,
                    region=region,
                    client=client,
                    operation="describe_metric_filters",
                    result_key="metricFilters",
                    api_calls=calls,
                    logGroupName=name,
                )
                if entry.status is not CollectionStatus.collected:
                    return entry  # discard any filters collected before the failure
                filters.extend(entry.data)
            return _build_entry(
                ctx,
                key=FILTERS,
                region=region,
                status=CollectionStatus.collected,
                data=filters,
                api_calls=calls,
            )
        except Exception as exc:  # noqa: BLE001 - no partial inventory
            return _failure_entry(
                ctx, key=FILTERS, region=region, api_calls=calls, exc=exc, service_disabled=()
            )
