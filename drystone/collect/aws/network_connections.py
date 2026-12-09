"""Collect regional inter-network configuration without testing connectivity."""

from drystone.audit.network_connections_archive import ROUTE_SEARCH, project_page
from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus

TGW_ATTACHMENTS = "ec2/transit_gateway_attachments"
TGW_TABLES = "ec2/transit_gateway_route_tables"
SERVICES = "ec2/vpc_endpoint_service_configurations"
BALANCERS = "elbv2/endpoint_service_load_balancers"
_DESCRIBE_TABLES = "DescribeTransitGatewayRouteTables"
_CONFIGURATIONS = "DescribeVpcEndpointServiceConfigurations"
_PERMISSIONS = "DescribeVpcEndpointServicePermissions"


def listed(operation, pages):
    rows = []
    for page in pages:
        member, projected = project_page(operation, page)
        rows.extend(projected[member])
    return rows


def gap(exc):
    code = (
        "MalformedNetworkListing"
        if isinstance(exc, MalformedNetworkListing)
        else aws_error_code(error_code(exc))
    )
    return classify_error(exc), code


def entry(ctx, region, key, actions, read, *args):
    try:
        rows = read(*args)
    except Exception as exc:  # noqa: BLE001 - discard incomplete listings; keep independent keys
        status, code = gap(exc)
        return _build_entry(
            ctx,
            key=key,
            region=region,
            api_calls=actions,
            data=None,
            status=status,
            code=code,
            message=code,
        )
    return _build_entry(
        ctx, key=key, region=region, api_calls=actions, data=rows, status=CollectionStatus.collected
    )


def child(row, field, read, *args):
    try:
        rows, status = read(*args)
    except Exception as exc:  # noqa: BLE001 - retain parent, but not any failed child listing
        status, code = gap(exc)
        row.update({f"{field}Status": status.value, f"{field}ErrorCode": code})
    else:
        row.update({field: rows, f"{field}Status": status})


def _routes(client, table_id):
    routes, seen = [], set()
    params = {
        "TransitGatewayRouteTableId": table_id,
        # Search requires a filter. Include both route types rather than excluding any state.
        "Filters": [{"Name": "type", "Values": ["static", "propagated"]}],
        "MaxResults": 1000,
    }
    while True:
        page = client.search_transit_gateway_routes(**params)
        member, projected = project_page(ROUTE_SEARCH, page)
        routes.extend(projected[member])
        token = projected.get("NextToken")
        if not token:
            more = projected.get("AdditionalRoutesAvailable")
            status = "truncated" if more is True else "collected" if more is False else "unknown"
            return routes, status
        if token in seen:
            raise MalformedNetworkListing
        seen.add(token)
        params["NextToken"] = token


class NetworkConnectionsCollector(Collector):
    service = "network_connections"
    produces = {
        TGW_ATTACHMENTS: ("ec2:DescribeTransitGatewayAttachments",),
        TGW_TABLES: (f"ec2:{_DESCRIBE_TABLES}", f"ec2:{ROUTE_SEARCH}"),
        SERVICES: (f"ec2:{_CONFIGURATIONS}", f"ec2:{_PERMISSIONS}"),
        BALANCERS: ("elasticloadbalancing:DescribeLoadBalancers",),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            for key, actions in self.produces.items():
                yield entry(ctx, region, key, actions, self._read, ctx, region, key)

    @staticmethod
    def _read(ctx, region, key):
        if key == BALANCERS:
            client = ctx.client("elbv2", region)
            return listed(
                "DescribeLoadBalancers", client.get_paginator("describe_load_balancers").paginate()
            )
        client = ctx.client("ec2", region)
        if key == TGW_ATTACHMENTS:
            return listed(
                "DescribeTransitGatewayAttachments",
                client.get_paginator("describe_transit_gateway_attachments").paginate(),
            )
        if key == TGW_TABLES:
            tables = listed(
                _DESCRIBE_TABLES,
                client.get_paginator("describe_transit_gateway_route_tables").paginate(),
            )
            for row in tables:
                child(row, "Routes", _routes, client, row["TransitGatewayRouteTableId"])
            return tables
        services = listed(
            _CONFIGURATIONS,
            client.get_paginator("describe_vpc_endpoint_service_configurations").paginate(),
        )
        for row in services:
            child(
                row,
                "AllowedPrincipals",
                lambda service_id: (
                    listed(
                        _PERMISSIONS,
                        client.get_paginator("describe_vpc_endpoint_service_permissions").paginate(
                            ServiceId=service_id
                        ),
                    ),
                    "collected",
                ),
                row["ServiceId"],
            )
        return services
