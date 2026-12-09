"""Read hosted zone and selected DNS record metadata once per full snapshot."""

from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.audit.route53_archive import COLLECTOR, LIST_RECORDS, LIST_ZONES, ZONES, project_page
from drystone.collect.aws.network_connections import child, entry
from drystone.collect.base import GLOBAL_REGION, Collector


def _listed(operation, member, call):
    rows, seen, token = [], set(), {}
    while True:
        page, token = project_page(operation, call(**token))
        rows.extend(page[member])
        if not token:
            return rows
        cursor = tuple(token.items())
        if cursor in seen:
            raise MalformedNetworkListing
        seen.add(cursor)


def _records(client, zone):
    return (
        _listed(
            LIST_RECORDS,
            "ResourceRecordSets",
            lambda **cursor: client.list_resource_record_sets(HostedZoneId=zone, **cursor),
        ),
        "collected",
    )


def _zones(ctx):
    client = ctx.client("route53", GLOBAL_REGION)
    zones = _listed(LIST_ZONES, "HostedZones", lambda **cursor: client.list_hosted_zones(**cursor))
    for zone in zones:
        child(zone, "Records", _records, client, zone["Id"])
    return zones


class Route53RecordsCollector(Collector):
    service = COLLECTOR
    scope = "global"
    produces = {ZONES: ("route53:ListHostedZones", "route53:ListResourceRecordSets")}

    def collect(self, ctx):
        yield entry(ctx, GLOBAL_REGION, ZONES, self.produces[ZONES], _zones, ctx)
