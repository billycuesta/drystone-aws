"""CloudTrail collector: management-event coverage per region.

``cloudtrail/management_event_coverage`` is evaluated per region (catalog:
regional evaluation + multi-region trails). ``DescribeTrails`` runs against the
evaluated region with ``includeShadowTrails=True``; per-trail detail calls
(``GetTrailStatus``, ``GetEventSelectors``) must be made against the trail's
HOME region for shadow trails, so they use a home-region client. Zero trails is
a real collected ``[]``; any sub-call failure makes the whole region entry an
error (never partial trail data).
"""

from collections.abc import Callable, Iterable
from typing import Any

from drystone.collect.base import (
    CollectionContext,
    Collector,
    _build_entry,
    _failure_entry,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEY_COVERAGE = "cloudtrail/management_event_coverage"
TRAIL_DESCRIPTIONS_KEY = "cloudtrail/trail_log_groups"


class CloudTrailCollector(Collector):
    service = "cloudtrail"
    scope = "regional"
    produces = {
        _KEY_COVERAGE: (
            "cloudtrail:DescribeTrails",
            "cloudtrail:GetTrailStatus",
            "cloudtrail:GetEventSelectors",
        ),
        TRAIL_DESCRIPTIONS_KEY: ("cloudtrail:DescribeTrails",),
    }

    def __init__(
        self,
        observe_trails: Callable[[CollectionContext, str, list[dict[str, Any]]], None]
        | None = None,
    ) -> None:
        self._observe_trails = observe_trails

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            try:
                listed = (
                    ctx.client("cloudtrail", region)
                    .describe_trails(includeShadowTrails=True)
                    .get("trailList")
                    or []
                )
            except Exception as exc:  # noqa: BLE001 - both inventories unknown
                for key in (TRAIL_DESCRIPTIONS_KEY, _KEY_COVERAGE):
                    yield _failure_entry(
                        ctx,
                        key=key,
                        region=region,
                        api_calls=self.produces[key],
                        exc=exc,
                        service_disabled=(),
                    )
                continue
            descriptions = [
                {
                    "TrailARN": trail["TrailARN"],
                    "CloudWatchLogsLogGroupArn": trail.get("CloudWatchLogsLogGroupArn"),
                    "S3BucketName": trail.get("S3BucketName"),
                    "KmsKeyId": trail.get("KmsKeyId"),
                }
                for trail in listed
            ]
            if self._observe_trails is not None:
                self._observe_trails(ctx, region, descriptions)
            yield _build_entry(
                ctx,
                key=TRAIL_DESCRIPTIONS_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=descriptions,
                api_calls=self.produces[TRAIL_DESCRIPTIONS_KEY],
            )
            yield self._coverage_for_region(ctx, region, listed=listed)

    def _coverage_for_region(
        self, ctx: CollectionContext, region: str, listed: list[dict[str, Any]] | None = None
    ) -> EvidenceEntry:
        api_calls = self.produces[_KEY_COVERAGE]
        trails: list[dict[str, Any]] = []
        try:
            client = ctx.client("cloudtrail", region)
            if listed is None:
                listed = client.describe_trails(includeShadowTrails=True).get("trailList") or []
            for trail in listed:
                trail_arn = str(trail["TrailARN"])
                home_region = str(trail.get("HomeRegion") or region)
                # Shadow trails: status and selectors live in the home region.
                home_client = (
                    client if home_region == region else ctx.client("cloudtrail", home_region)
                )
                status = home_client.get_trail_status(Name=trail_arn)
                selectors = home_client.get_event_selectors(TrailName=trail_arn)
                trails.append(
                    {
                        "TrailARN": trail_arn,
                        "CloudWatchLogsLogGroupArn": trail.get("CloudWatchLogsLogGroupArn"),
                        "HomeRegion": home_region,
                        "IsMultiRegionTrail": trail.get("IsMultiRegionTrail"),
                        "IncludeGlobalServiceEvents": trail.get("IncludeGlobalServiceEvents"),
                        "IsLogging": status.get("IsLogging"),
                        "EventSelectors": list(selectors.get("EventSelectors") or []),
                        "AdvancedEventSelectors": list(
                            selectors.get("AdvancedEventSelectors") or []
                        ),
                    }
                )
        except Exception as exc:  # noqa: BLE001 - never partial, whole region entry
            return _failure_entry(
                ctx,
                key=_KEY_COVERAGE,
                region=region,
                api_calls=api_calls,
                exc=exc,
                service_disabled=(),
            )
        return _build_entry(
            ctx,
            key=_KEY_COVERAGE,
            region=region,
            status=CollectionStatus.collected,
            data=trails,
            api_calls=api_calls,
        )
