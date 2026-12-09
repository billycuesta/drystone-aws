"""Pure, deterministic network topology derived from regional AWS evidence."""

from collections.abc import Iterable, Mapping
from typing import Any

from drystone.core.evidence import CollectionStatus, EvidenceEntry

_KEYS = (
    "vpcs",
    "subnets",
    "route_tables",
    "internet_gateways",
    "egress_only_internet_gateways",
    "nat_gateways",
    "vpc_peering_connections",
    "transit_gateways",
    "transit_gateway_vpc_attachments",
    "vpn_gateways",
    "vpn_connections",
    "customer_gateways",
    "vpc_endpoints",
)


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    return value


def _records(entries: Mapping[str, EvidenceEntry], key: str) -> list[dict[str, Any]] | None:
    evidence = entries.get(f"ec2/{key}")
    if evidence is None or evidence.status is not CollectionStatus.collected:
        return None
    if not isinstance(evidence.data, (list, tuple)) or any(
        not isinstance(row, Mapping) for row in evidence.data
    ):
        raise ValueError(f"ec2/{key} must contain a list of AWS records")
    return [_plain(row) for row in evidence.data]


def _sorted(records: list[dict[str, Any]], field: str) -> list[dict[str, Any]]:
    return sorted(records, key=lambda row: str(row.get(field) or ""))


_ROUTE_TARGET_FIELDS = (
    "GatewayId",
    "NatGatewayId",
    "EgressOnlyInternetGatewayId",
    "TransitGatewayId",
    "NetworkInterfaceId",
    "InstanceId",
    "VpcEndpointId",
    "VpcPeeringConnectionId",
    "LocalGatewayId",
    "CarrierGatewayId",
    "CoreNetworkArn",
    "OdbNetworkArn",
)


def _classify(
    table: dict[str, Any] | None, vpc_id: str, inputs: dict[str, list[dict[str, Any]] | None]
) -> tuple[str, list[dict[str, Any]]]:
    if table is None:
        return "unknown", []
    routes = table.get("Routes")
    if not isinstance(routes, (list, tuple)):
        return "unknown", []
    public = False
    private = False
    other = False
    uncertain = False
    targets = []
    for route in routes:
        if not isinstance(route, Mapping):
            uncertain = True
            continue
        destination = route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
        if destination not in ("0.0.0.0/0", "::/0"):
            continue
        route_state = route.get("State") or "active"
        blackhole = route_state == "blackhole"
        route_targets = [
            (field, route[field]) for field in _ROUTE_TARGET_FIELDS if route.get(field)
        ] or [(None, None)]
        for target_type, target_id in route_targets:
            target = {
                "type": target_type,
                "id": target_id,
                "state": route_state,
                "blackhole": blackhole,
            }
            targets.append(target)
            if blackhole:
                continue
            if (
                target_type == "GatewayId"
                and isinstance(target_id, str)
                and target_id.startswith("igw-")
            ):
                records = inputs["internet_gateways"]
                if records is None:
                    uncertain = True
                    continue
                gateway = next(
                    (item for item in records if item.get("InternetGatewayId") == target_id), None
                )
                if gateway is None:
                    uncertain = True
                elif any(
                    attachment.get("VpcId") == vpc_id
                    for attachment in gateway.get("Attachments", [])
                ):
                    public = True
                else:
                    uncertain = True
            elif target_type == "NatGatewayId":
                records = inputs["nat_gateways"]
                if records is None:
                    uncertain = True
                    continue
                gateway = next(
                    (item for item in records if item.get("NatGatewayId") == target_id), None
                )
                if gateway is None or gateway.get("VpcId") != vpc_id:
                    uncertain = True
                    continue
                gateway_state = gateway.get("State")
                target["gateway_state"] = gateway_state
                if gateway_state == "available":
                    private = True
                elif gateway_state in ("deleted", "failed", "deleting", "pending"):
                    other = True
                else:
                    uncertain = True
            elif target_type == "EgressOnlyInternetGatewayId":
                records = inputs["egress_only_internet_gateways"]
                if records is None:
                    uncertain = True
                    continue
                gateway = next(
                    (
                        item
                        for item in records
                        if item.get("EgressOnlyInternetGatewayId") == target_id
                    ),
                    None,
                )
                if gateway is None:
                    uncertain = True
                elif any(
                    attachment.get("VpcId") == vpc_id
                    for attachment in gateway.get("Attachments", [])
                ):
                    private = True
                else:
                    uncertain = True
            elif target_type is None:
                uncertain = True
            else:
                other = True
    targets.sort(key=lambda row: (row["type"] or "", row["id"] or "", row["state"] or ""))
    if public:
        classification = "public"
    elif uncertain:
        classification = "unknown"
    elif private:
        classification = "private_with_egress"
    elif other:
        classification = "default_route_other"
    else:
        classification = "isolated"
    return classification, targets


def _subnets(
    vpc_id: str, inputs: dict[str, list[dict[str, Any]] | None]
) -> list[dict[str, Any]] | None:
    records = inputs["subnets"]
    if records is None:
        return None
    tables = inputs["route_tables"]
    main = None
    explicit = {}
    if tables is not None:
        for table in tables:
            if table.get("VpcId") != vpc_id:
                continue
            for association in table.get("Associations", []):
                if association.get("Main") is True:
                    main = table
                if association.get("SubnetId"):
                    explicit[association["SubnetId"]] = table
    result = []
    for subnet in _sorted([row for row in records if row.get("VpcId") == vpc_id], "SubnetId"):
        table = explicit.get(subnet.get("SubnetId"), main)
        classification, default_route_targets = _classify(table, vpc_id, inputs)
        result.append(
            {
                "subnet_id": subnet.get("SubnetId"),
                "cidr_block": subnet.get("CidrBlock"),
                "availability_zone": subnet.get("AvailabilityZone"),
                "route_table_id": table.get("RouteTableId") if table else None,
                "classification": classification,
                "default_route_targets": default_route_targets,
            }
        )
    return result


def _connections(vpc_id: str, inputs: dict[str, list[dict[str, Any]] | None]) -> dict[str, Any]:
    peerings = inputs["vpc_peering_connections"]
    peers = None
    if peerings is not None:
        peers = []
        for row in peerings:
            for own, other in (
                ("RequesterVpcInfo", "AccepterVpcInfo"),
                ("AccepterVpcInfo", "RequesterVpcInfo"),
            ):
                if row.get(own, {}).get("VpcId") == vpc_id:
                    peers.append(
                        {
                            "peering_id": row.get("VpcPeeringConnectionId"),
                            "peer_vpc_id": row.get(other, {}).get("VpcId"),
                            "peer_account_id": row.get(other, {}).get("OwnerId"),
                            "state": (row.get("Status") or {}).get("Code"),
                            "active": (
                                (row.get("Status") or {}).get("Code") == "active"
                                if (row.get("Status") or {}).get("Code") is not None
                                else None
                            ),
                        }
                    )
        peers.sort(key=lambda row: (row["peering_id"] or "", row["peer_vpc_id"] or ""))
    attachments = inputs["transit_gateway_vpc_attachments"]
    gateways = inputs["vpn_gateways"]
    attached_gateways = (
        None
        if gateways is None
        else _sorted(
            [
                gateway
                for gateway in gateways
                if any(
                    attachment.get("VpcId") == vpc_id
                    for attachment in gateway.get("VpcAttachments", [])
                )
            ],
            "VpnGatewayId",
        )
    )
    vpns = inputs["vpn_connections"]
    connections = (
        None
        if vpns is None or gateways is None
        else _sorted(
            [
                vpn
                for vpn in vpns
                if vpn.get("VpnGatewayId")
                in {gateway.get("VpnGatewayId") for gateway in attached_gateways}
            ],
            "VpnConnectionId",
        )
    )
    endpoints = inputs["vpc_endpoints"]
    by_service = None
    if endpoints is not None:
        by_service = {}
        for endpoint in _sorted(
            [row for row in endpoints if row.get("VpcId") == vpc_id], "VpcEndpointId"
        ):
            by_service.setdefault(endpoint.get("ServiceName"), []).append(endpoint)
        by_service = dict(sorted(by_service.items()))
    return {
        "peerings": peers,
        "transit_gateway_attachments": None
        if attachments is None
        else _sorted(
            [row for row in attachments if row.get("VpcId") == vpc_id], "TransitGatewayAttachmentId"
        ),
        "vpn_connections": connections,
        "virtual_private_gateways": attached_gateways,
        "endpoints_by_service": by_service,
    }


def build_network_map(entries: Iterable[EvidenceEntry]) -> dict[str, Any]:
    """Build a regional VPC map; unavailable inputs remain explicitly unknown."""
    regions: dict[str, dict[str, EvidenceEntry]] = {}
    for entry in entries:
        if entry.region == "global" or not entry.key.startswith("ec2/"):
            continue
        region = regions.setdefault(entry.region, {})
        if entry.key in region:
            raise ValueError(f"duplicate network evidence: {entry.region}/{entry.key}")
        region[entry.key] = entry
    result = {}
    for region_name, evidence in sorted(regions.items()):
        inputs = {key: _records(evidence, key) for key in _KEYS}
        vpcs = inputs["vpcs"]
        mapped = None
        if vpcs is not None:
            mapped = {}
            for vpc in _sorted(vpcs, "VpcId"):
                vpc_id = vpc["VpcId"]
                blocks = [vpc["CidrBlock"]] if vpc.get("CidrBlock") else []
                blocks.extend(
                    item["CidrBlock"]
                    for item in vpc.get("CidrBlockAssociationSet", [])
                    if item.get("CidrBlock") and item["CidrBlock"] not in blocks
                )
                blocks.extend(
                    item["Ipv6CidrBlock"]
                    for item in vpc.get("Ipv6CidrBlockAssociationSet", [])
                    if item.get("Ipv6CidrBlock") and item["Ipv6CidrBlock"] not in blocks
                )
                mapped[vpc_id] = {
                    "cidr_blocks": sorted(blocks),
                    "is_default": vpc.get("IsDefault"),
                    "subnets": _subnets(vpc_id, inputs),
                    "connections": _connections(vpc_id, inputs),
                }
        result[region_name] = {
            "unknown_inputs": [f"ec2/{key}" for key in _KEYS if inputs[key] is None],
            "vpcs": mapped,
        }
    return {"regions": result}
