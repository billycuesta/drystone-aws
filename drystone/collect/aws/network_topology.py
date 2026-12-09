"""Full regional EC2 network topology, independently collected by resource type."""

from collections.abc import Iterable, Mapping
from typing import Any

from drystone.audit.raw import SECRET_FIELD_PLACEHOLDER
from drystone.collect.base import (
    CollectionContext,
    Collector,
    _failure_entry,
    collect_call,
    collect_paginated,
)
from drystone.core.evidence import EvidenceEntry

# Evidence key -> (botocore operation, response member, IAM authorization action).
# The three VPN/customer gateway Describe APIs have no pagination in the EC2 model.
NETWORK_TYPES = {
    "ec2/vpcs": ("describe_vpcs", "Vpcs", "ec2:DescribeVpcs"),
    "ec2/subnets": ("describe_subnets", "Subnets", "ec2:DescribeSubnets"),
    "ec2/route_tables": ("describe_route_tables", "RouteTables", "ec2:DescribeRouteTables"),
    "ec2/internet_gateways": (
        "describe_internet_gateways",
        "InternetGateways",
        "ec2:DescribeInternetGateways",
    ),
    "ec2/egress_only_internet_gateways": (
        "describe_egress_only_internet_gateways",
        "EgressOnlyInternetGateways",
        "ec2:DescribeEgressOnlyInternetGateways",
    ),
    "ec2/nat_gateways": ("describe_nat_gateways", "NatGateways", "ec2:DescribeNatGateways"),
    "ec2/vpc_peering_connections": (
        "describe_vpc_peering_connections",
        "VpcPeeringConnections",
        "ec2:DescribeVpcPeeringConnections",
    ),
    "ec2/transit_gateways": (
        "describe_transit_gateways",
        "TransitGateways",
        "ec2:DescribeTransitGateways",
    ),
    "ec2/transit_gateway_vpc_attachments": (
        "describe_transit_gateway_vpc_attachments",
        "TransitGatewayVpcAttachments",
        "ec2:DescribeTransitGatewayVpcAttachments",
    ),
    "ec2/vpn_gateways": ("describe_vpn_gateways", "VpnGateways", "ec2:DescribeVpnGateways"),
    "ec2/vpn_connections": (
        "describe_vpn_connections",
        "VpnConnections",
        "ec2:DescribeVpnConnections",
    ),
    "ec2/customer_gateways": (
        "describe_customer_gateways",
        "CustomerGateways",
        "ec2:DescribeCustomerGateways",
    ),
    "ec2/vpc_endpoints": ("describe_vpc_endpoints", "VpcEndpoints", "ec2:DescribeVpcEndpoints"),
}


def _redact_vpn_options(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            key: SECRET_FIELD_PLACEHOLDER
            if str(key).lower() == "presharedkey"
            else _redact_vpn_options(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_vpn_options(item) for item in value]
    return value


def _redact_vpn_connections(connections: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    redacted = []
    for connection in connections:
        if not isinstance(connection, Mapping):
            redacted.append(connection)
            continue
        redacted.append(
            {
                key: SECRET_FIELD_PLACEHOLDER
                if str(key).lower() == "customergatewayconfiguration"
                else _redact_vpn_options(value)
                if str(key).lower() == "options"
                else value
                for key, value in connection.items()
            }
        )
    return redacted


class NetworkTopologyCollector(Collector):
    """Collect raw network structure across every selected region."""

    service = "ec2"
    scope = "regional"
    produces = {key: (action,) for key, (_, _, action) in NETWORK_TYPES.items()}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        for region in ctx.regions:
            for key in NETWORK_TYPES:
                try:
                    client = ctx.client("ec2", region)
                except Exception as exc:  # noqa: BLE001 - failure belongs to this key and region
                    yield _failure_entry(
                        ctx,
                        key=key,
                        region=region,
                        api_calls=self.produces[key],
                        exc=exc,
                        service_disabled=(),
                    )
                    continue
                yield self._collect_type(ctx, region, key, client)

    def _collect_type(
        self, ctx: CollectionContext, region: str, key: str, client: object
    ) -> EvidenceEntry:
        operation, result_key, _ = NETWORK_TYPES[key]
        args = dict(
            ctx=ctx,
            key=key,
            region=region,
            client=client,
            result_key=result_key,
            api_calls=self.produces[key],
        )
        # Literal operations are required by the read-only AST contract.
        if operation == "describe_vpcs":
            return collect_paginated(**args, operation="describe_vpcs")
        if operation == "describe_subnets":
            return collect_paginated(**args, operation="describe_subnets")
        if operation == "describe_route_tables":
            return collect_paginated(**args, operation="describe_route_tables")
        if operation == "describe_internet_gateways":
            return collect_paginated(**args, operation="describe_internet_gateways")
        if operation == "describe_egress_only_internet_gateways":
            return collect_paginated(**args, operation="describe_egress_only_internet_gateways")
        if operation == "describe_nat_gateways":
            return collect_paginated(**args, operation="describe_nat_gateways")
        if operation == "describe_vpc_peering_connections":
            return collect_paginated(**args, operation="describe_vpc_peering_connections")
        if operation == "describe_transit_gateways":
            return collect_paginated(**args, operation="describe_transit_gateways")
        if operation == "describe_transit_gateway_vpc_attachments":
            return collect_paginated(**args, operation="describe_transit_gateway_vpc_attachments")
        if operation == "describe_vpn_gateways":
            return collect_call(**args, operation="describe_vpn_gateways")
        if operation == "describe_vpn_connections":
            return collect_call(
                **args,
                operation="describe_vpn_connections",
                transform=_redact_vpn_connections,
            )
        if operation == "describe_customer_gateways":
            return collect_call(**args, operation="describe_customer_gateways")
        if operation == "describe_vpc_endpoints":
            return collect_paginated(**args, operation="describe_vpc_endpoints")
        raise ValueError(f"unsupported network topology operation: {operation}")
