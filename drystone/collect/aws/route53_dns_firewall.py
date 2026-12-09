"""Collect Route 53 Resolver DNS Firewall associations without reading any rules."""

from drystone.audit.network_inspection_archive import association
from drystone.collect.base import Collector, collect_paginated
from drystone.core.evidence import CollectionStatus, EvidenceEntry

ASSOCIATIONS = "route53resolver/firewall_rule_group_associations"


class Route53DnsFirewallCollector(Collector):
    service = "route53_dns_firewall"
    scope = "regional"
    produces = {ASSOCIATIONS: ("route53resolver:ListFirewallRuleGroupAssociations",)}

    def collect(self, ctx):
        for region in ctx.regions:
            client = ctx.client("route53resolver", region)
            listing = collect_paginated(
                ctx,
                key=ASSOCIATIONS,
                region=region,
                client=client,
                operation="list_firewall_rule_group_associations",
                result_key="FirewallRuleGroupAssociations",
                api_calls=self.produces[ASSOCIATIONS],
            )
            if listing.status is CollectionStatus.collected:
                listing = EvidenceEntry.model_validate(
                    listing.model_dump(exclude={"data"})
                    | {"data": [association(row) for row in listing.data]}
                )
            yield listing
