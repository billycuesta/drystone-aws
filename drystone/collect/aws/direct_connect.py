"""Describe regional Direct Connect links and account-wide gateway relationships."""

from drystone.audit.network_connections_archive import project_page
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.collect.aws.network_connections import child, entry, listed
from drystone.collect.base import GLOBAL_REGION, Collector

DX_CONNECTIONS = "directconnect/connections"
DX_INTERFACES = "directconnect/virtual_interfaces"
DX_GATEWAYS = "directconnect/gateways"
_GATEWAYS = "DescribeDirectConnectGateways"
_ASSOCIATIONS = "DescribeDirectConnectGatewayAssociations"
_ATTACHMENTS = "DescribeDirectConnectGatewayAttachments"


def _regional(ctx, region, key):
    client = ctx.client("directconnect", region)
    seen, rows, params = set(), [], {}
    # The service model supports nextToken even where botocore has no paginator.
    while True:
        if key == DX_CONNECTIONS:
            operation, page = "DescribeConnections", client.describe_connections(**params)
        else:
            operation, page = (
                "DescribeVirtualInterfaces",
                client.describe_virtual_interfaces(**params),
            )
        member, projected = project_page(operation, page, region=region)
        rows.extend(projected[member])
        token = projected.get("nextToken")
        if not token:
            return rows
        if token in seen:
            raise MalformedNetworkListing
        seen.add(token)
        params["nextToken"] = token


class DirectConnectCollector(Collector):
    service = "direct_connect"
    produces = {
        DX_CONNECTIONS: ("directconnect:DescribeConnections",),
        DX_INTERFACES: ("directconnect:DescribeVirtualInterfaces",),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            for key, actions in self.produces.items():
                yield entry(
                    ctx,
                    region,
                    key,
                    actions,
                    _regional,
                    ctx,
                    region,
                    key,
                )


def _gateways(client):
    gateways = listed(
        _GATEWAYS, client.get_paginator("describe_direct_connect_gateways").paginate()
    )
    for row in gateways:
        params = {"directConnectGatewayId": row["directConnectGatewayId"]}
        child(
            row,
            "Associations",
            lambda params: (
                listed(
                    _ASSOCIATIONS,
                    client.get_paginator("describe_direct_connect_gateway_associations").paginate(
                        **params
                    ),
                ),
                "collected",
            ),
            params,
        )
        child(
            row,
            "Attachments",
            lambda params: (
                listed(
                    _ATTACHMENTS,
                    client.get_paginator("describe_direct_connect_gateway_attachments").paginate(
                        **params
                    ),
                ),
                "collected",
            ),
            params,
        )
    return gateways


class DirectConnectGatewaysCollector(Collector):
    service = "direct_connect_gateways"
    scope = "global"
    produces = {
        DX_GATEWAYS: tuple(f"directconnect:{op}" for op in (_GATEWAYS, _ASSOCIATIONS, _ATTACHMENTS))
    }

    def collect(self, ctx):
        # The partition home endpoint is stable even if confirmed regions are reordered.
        yield entry(
            ctx,
            GLOBAL_REGION,
            DX_GATEWAYS,
            self.produces[DX_GATEWAYS],
            lambda: _gateways(ctx.client("directconnect", GLOBAL_REGION)),
        )
