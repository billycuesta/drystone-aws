"""Closed raw-archive projections for EC2 network topology and regional inventory reads.

The topology collector (collect/aws/network_topology.py, recorder label "ec2") keeps every item of
each response member it reads, so its projection keeps those items whole. Only the rest of the
response is dropped, such as pagination tokens. Customer gateway configuration and VPN pre-shared
keys are redacted by field name by the shared recorder, exactly as the evidence redacts them.

The regional inventory (collect/aws/inventory.py, recorder label "inventory") keeps only the
identifying members listed below from each item. Tags, descriptions, address ranges, rules and
policy documents are never archived from these reads. Errors keep only the classified error code.
"""

from collections.abc import Callable, Mapping
from typing import Any

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.network_path_archive import MalformedNetworkListing

TOPOLOGY = "ec2"
INVENTORY = "inventory"
SERVICE = "ec2"

# Topology: operation -> (response member kept whole, read as one non-paginated call).
TOPOLOGY_MEMBERS = {
    "DescribeCustomerGateways": ("CustomerGateways", True),
    "DescribeEgressOnlyInternetGateways": ("EgressOnlyInternetGateways", False),
    "DescribeInternetGateways": ("InternetGateways", False),
    "DescribeNatGateways": ("NatGateways", False),
    "DescribeRouteTables": ("RouteTables", False),
    "DescribeSubnets": ("Subnets", False),
    "DescribeTransitGatewayVpcAttachments": ("TransitGatewayVpcAttachments", False),
    "DescribeTransitGateways": ("TransitGateways", False),
    "DescribeVpcEndpoints": ("VpcEndpoints", False),
    "DescribeVpcPeeringConnections": ("VpcPeeringConnections", False),
    "DescribeVpcs": ("Vpcs", False),
    "DescribeVpnConnections": ("VpnConnections", True),
    "DescribeVpnGateways": ("VpnGateways", True),
}

# Inventory: operation -> (response member, identifying members kept per item, non-paginated).
INVENTORY_MEMBERS = {
    "DescribeAddresses": ("Addresses", ("AllocationId", "PublicIp"), True),
    "DescribeInternetGateways": ("InternetGateways", ("InternetGatewayId", "Attachments"), False),
    "DescribeNatGateways": ("NatGateways", ("NatGatewayId",), False),
    "DescribeRouteTables": ("RouteTables", ("RouteTableId", "VpcId", "Associations"), False),
    "DescribeSecurityGroups": ("SecurityGroups", ("GroupId", "GroupName", "VpcId"), False),
    "DescribeSubnets": ("Subnets", ("SubnetId", "VpcId", "DefaultForAz"), False),
    "DescribeVolumes": ("Volumes", ("VolumeId",), False),
    "DescribeVpcs": ("Vpcs", ("VpcId", "IsDefault"), False),
}

OPERATIONS = frozenset(
    [(TOPOLOGY, SERVICE, operation) for operation in TOPOLOGY_MEMBERS]
    + [(INVENTORY, SERVICE, operation) for operation in INVENTORY_MEMBERS]
)


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise MalformedNetworkListing
    return value


def _rows(response: Any, member: str, *, required: bool) -> list[Mapping[str, Any]]:
    payload = _mapping(response)
    if required and member not in payload:
        raise MalformedNetworkListing
    rows = payload.get(member) or []
    if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
        raise MalformedNetworkListing
    return rows


def _topology(operation: str) -> Callable[[Any], dict[str, Any]]:
    member, required = TOPOLOGY_MEMBERS[operation]

    def project(response: Any) -> dict[str, Any]:
        return {member: [dict(row) for row in _rows(response, member, required=required)]}

    return project


def _inventory(operation: str) -> Callable[[Any], dict[str, Any]]:
    member, fields, required = INVENTORY_MEMBERS[operation]

    def project(response: Any) -> dict[str, Any]:
        rows = _rows(response, member, required=required)
        return {member: [{field: row[field] for field in fields if field in row} for row in rows]}

    return project


_PROJECTIONS: dict[tuple[str, str], Callable[[Any], dict[str, Any]]] = {
    **{(TOPOLOGY, operation): _topology(operation) for operation in TOPOLOGY_MEMBERS},
    **{(INVENTORY, operation): _inventory(operation) for operation in INVENTORY_MEMBERS},
}


def project_archive(collector, operation, *, params, response, error, http_status):
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    try:
        kept = _PROJECTIONS[(collector, operation)](response)
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    return {}, kept, None, "success"
