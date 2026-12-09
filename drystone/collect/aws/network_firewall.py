"""Collect Network Firewall existence and VPC placement without reading policies or rules."""

from drystone.audit.network_inspection_archive import firewall
from drystone.collect.base import Collector, collect_call, collect_paginated
from drystone.core.evidence import CollectionStatus, EvidenceEntry

FIREWALLS = "network-firewall/firewalls"


class NetworkFirewallCollector(Collector):
    service = "network_firewall"
    scope = "regional"
    produces = {FIREWALLS: ("network-firewall:ListFirewalls", "network-firewall:DescribeFirewall")}

    def collect(self, ctx):
        for region in ctx.regions:
            yield self._region(ctx, region)

    def _region(self, ctx, region):
        client = ctx.client("network-firewall", region)
        args = dict(
            ctx=ctx, key=FIREWALLS, region=region, client=client, api_calls=self.produces[FIREWALLS]
        )
        listing = collect_paginated(**args, operation="list_firewalls", result_key="Firewalls")
        if listing.status is not CollectionStatus.collected:
            return listing
        rows = []
        for record in listing.data:
            arn = firewall(record).get("FirewallArn")
            if not arn:
                rows.append({"DetailsStatus": "error"})
                continue
            detail = collect_call(
                **args,
                operation="describe_firewall",
                result_key="Firewall",
                transform=firewall,
                FirewallArn=arn,
            )
            if (
                detail.status is CollectionStatus.collected
                and detail.data.get("FirewallArn") == arn
            ):
                rows.append(detail.model_dump()["data"])
            else:
                status = (
                    detail.status.value
                    if detail.status is not CollectionStatus.collected
                    else "error"
                )
                rows.append({"FirewallArn": arn, "DetailsStatus": status})
        return EvidenceEntry.model_validate(listing.model_dump(exclude={"data"}) | {"data": rows})
