"""Select routes and validate their targets using only saved regional topology."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

from .endpoints import (
    EIGWS,
    ENIS,
    IGWS,
    NATS,
    PEERS,
    PREFIX_LISTS,
    ROUTES,
    SUBNETS,
    TGWS,
    VGWS,
    VPC_ENDPOINTS,
    records,
    text,
)
from .prefix_lists import match_prefix_list


@dataclass(frozen=True)
class Route:
    action: str = "unknown"
    rule: str = "missing_evidence"
    detail: dict = field(default_factory=dict)
    refs: tuple[tuple[str, str], ...] = ()
    nat: Mapping | None = None

    def decide(self, action, rule):
        return replace(self, action=action, rule=rule)


_TARGETS = (
    "GatewayId",
    "EgressOnlyInternetGatewayId",
    "NatGatewayId",
    "TransitGatewayId",
    "VpcPeeringConnectionId",
    "NetworkInterfaceId",
    "InstanceId",
    "LocalGatewayId",
    "CarrierGatewayId",
    "CoreNetworkArn",
    "VpcEndpointId",
    "OdbNetworkArn",
    "IpAddress",
)
_TARGET_KEYS = {
    "igw": (IGWS, "InternetGatewayId"),
    "eigw": (EIGWS, "EgressOnlyInternetGatewayId"),
    "nat": (NATS, "NatGatewayId"),
    "pcx": (PEERS, "VpcPeeringConnectionId"),
    "tgw": (TGWS, "TransitGatewayId"),
    "vgw": (VGWS, "VpnGatewayId"),
    "vpce": (VPC_ENDPOINTS, "VpcEndpointId"),
    "eni": (ENIS, "NetworkInterfaceId"),
}
_TARGET_KINDS = {
    "EgressOnlyInternetGatewayId": "eigw",
    "NatGatewayId": "nat",
    "TransitGatewayId": "tgw",
    "VpcPeeringConnectionId": "pcx",
    "NetworkInterfaceId": "eni",
    "InstanceId": "instance",
    "VpcEndpointId": "vpce",
}
_DEAD = {
    "deleted",
    "deleting",
    "failed",
    "failing",
    "expired",
    "rejected",
    "rejecting",
    "detached",
    "detaching",
    "blackhole",
}


def network(value):
    try:
        return ip_network(text(value), strict=False)
    except ValueError:
        return None


def ip(value):
    try:
        return ip_address(text(value))
    except ValueError:
        return None


def _association_state(row):
    state = row.get("AssociationState", {})
    return state.get("State", "associated") if isinstance(state, Mapping) else None


def table_association(rows, eni, *, main_only=False):
    """Return the effective table and its explicit or inherited association."""
    explicit, main = [], []
    for row in rows or ():
        if row.get("VpcId") != eni.get("VpcId"):
            continue
        associations = records(row.get("Associations"))
        if associations is None:
            return None, None
        for assoc in associations:
            match = not main_only and assoc.get("SubnetId") == eni["SubnetId"]
            if not (match or assoc.get("Main") is True):
                continue
            state = _association_state(assoc)
            if state == "disassociated":
                continue
            (explicit if match else main).append((state, row))
    chosen = explicit or main
    if len(chosen) != 1 or chosen[0][0] != "associated":
        return None, None
    return chosen[0][1], "explicit" if explicit else "main"


def _select(evidence, region, table, address, service):
    refs = ((ROUTES, region),)
    if (
        table is None
        or not text(table.get("RouteTableId"))
        or (routes := records(table.get("Routes"))) is None
    ):
        return Route(refs=refs), "", ""
    if any("DestinationPrefixListId" in row for row in routes):
        refs += ((PREFIX_LISTS, region),)
    detail = {"table": table["RouteTableId"]}
    base = Route(detail=detail, refs=refs)
    matches, gaps = [], {}
    key, other = (
        ("DestinationCidrBlock", "DestinationIpv6CidrBlock")
        if address.version == 4
        else ("DestinationIpv6CidrBlock", "DestinationCidrBlock")
    )
    malformed = False
    for route in routes:
        if "DestinationPrefixListId" in route:
            identifier = text(route["DestinationPrefixListId"])
            match = match_prefix_list(evidence, region, identifier, address, service)
            if match.gap:
                gaps[identifier] = match.detail
            elif match.service:
                # A symbolic query has no concrete IP to rank against CIDR routes.
                matches.append((0, route, identifier, match.detail))
            elif service is None and match.entry is not None:
                matches.append((match.entry.prefixlen, route, identifier, match.detail))
            continue
        if service or (key not in route and other in route):
            continue
        cidr = network(route.get(key))
        if cidr is None or cidr.version != address.version:
            malformed = True
            continue
        # The named internet endpoint asks for the default route, not a sampled IP.
        matches_address = (
            address.subnet_of(cidr)
            if isinstance(address, (IPv4Network, IPv6Network))
            else address in cidr
        )
        if matches_address:
            matches.append((cidr.prefixlen, route, route[key], {}))
    if gaps:
        first, *others = [gaps[key] for key in sorted(gaps)]
        detail = {**detail, **first}
        if others:
            detail["prefix_list_alternatives"] = others
        return replace(base, rule="prefix_list", detail=detail), "", ""
    if malformed:
        return base, "", ""
    if not matches:
        if service:
            return base.decide("unknown", "aws_service_range"), "", ""
        return base.decide("block", "no_matching_route"), "", ""
    maximum = max(rank for rank, *_ in matches)
    best = [row for row in matches if row[0] == maximum]
    if len(best) != 1:
        options = sorted({dest: info for _, _, dest, info in best if info}.items())
        if options:
            base = replace(
                base, detail={**detail, "prefix_list_alternatives": [info for _, info in options]}
            )
        return base, "", ""
    _, route, destination, prefix_detail = best[0]
    return _decode_route(base, route, destination, prefix_detail, service)


def _decode_route(base, route, destination, prefix_detail, service):
    fields = [field for field in _TARGETS if text(route.get(field))]
    if set(fields) == {"NetworkInterfaceId", "InstanceId"}:
        # An instance route reports both identities; the ENI is the next hop.
        fields = ["NetworkInterfaceId"]
    target = "/".join(route[key] for key in fields)
    detail = base.detail
    detail |= {"destination": destination, "target": target, "state": route.get("State")}
    detail.update(prefix_detail)
    if "NetworkInterfaceId" in fields and route.get("InstanceId"):
        detail["instance"] = route["InstanceId"]
    if route.get("State") in ("blackhole", "filtered"):
        return base.decide("block", route["State"]), "", ""
    if route.get("State") != "active" or len(fields) != 1:
        return base, "", ""
    kind = _TARGET_KINDS.get(fields[0], "unsupported")
    if fields[0] == "GatewayId":
        if target == "local":
            kind = "local"
        else:
            kind = target.partition("-")[0]
            if kind not in {"igw", "vgw", "vpce"}:
                kind = "unsupported"
    if service and kind != "vpce":
        return base.decide("unknown", "aws_service_range"), "", ""
    return base, kind, target


def _target(evidence, region, lookup, target):
    key, id_field = lookup
    rows = evidence.rows(key, region)
    if rows is None or any(not text(row.get(id_field)) for row in rows):
        return None, "unknown"
    matches = [row for row in rows if row[id_field] == target]
    if not matches:
        return None, "block"
    return (matches[0], None) if len(matches) == 1 else (None, "unknown")


def _status(state, ready):
    state = text(state).lower()
    return "block" if state in _DEAD else None if state in ready else "unknown"


def _attachment(row, vpc, key):
    attachments = records(row.get(key))
    if attachments is None or any(not text(item.get("VpcId")) for item in attachments):
        return "unknown"
    matches = [item for item in attachments if item["VpcId"] == vpc]
    if not matches:
        return "block"
    if len(matches) != 1:
        return "unknown"
    return _status(matches[0].get("State"), {"available", "attached"})


def _peering(route, row, region, vpc, peer):
    # First validate the actual attachment to the subnet's VPC, even when the other
    # end is outside the account or the query doesn't name the other end.
    infos = [row.get(name) for name in ("RequesterVpcInfo", "AccepterVpcInfo")]
    if any(not isinstance(info, Mapping) or not text(info.get("VpcId")) for info in infos):
        return route
    sides = [(info.get("Region") or region, info["VpcId"]) for info in infos]
    if (region, vpc) not in sides:
        return route.decide("block", "wrong_route_target")
    owners = [text(info.get("OwnerId")) for info in infos]
    if not all(owners):
        return route
    if owners[0] != owners[1]:
        return route.decide("unknown", "cross_account_peering")
    if peer is None or peer != sides[1 - sides.index((region, vpc))]:
        return route.decide("block", "wrong_route_target")
    return route.decide("allow", "peering")


def _instance(rows, target, vpc):
    if rows is None:
        return "unknown"
    states = {
        _status(row.get("Status"), {"in-use"})
        for row in rows
        if row.get("VpcId") == vpc
        and isinstance(attachment := row.get("Attachment"), Mapping)
        and attachment.get("InstanceId") == target
    }
    return None if None in states else "unknown" if "unknown" in states else "block"


def _unavailable(route, action):
    return route.decide(action, "deleted_route_target" if action == "block" else "missing_evidence")


def _hop(evidence, region, eni, address, *, peer=None, mode=None, service=None):
    table, _ = table_association(evidence.rows(ROUTES, region), eni)
    route, kind, target = _select(evidence, region, table, address, service)
    if not kind:
        return route
    return _check_hop(evidence, region, eni["VpcId"], route, kind, target, address, peer, mode)


def _check_hop(evidence, region, vpc, route, kind, target, address, peer, mode):
    if not kind:
        return route
    if kind == "local":
        if peer == (region, vpc):
            return route.decide("allow", "local")
        return route.decide("block", "wrong_route_target")
    if kind == "instance":
        route = replace(route, refs=(*route.refs, (ENIS, region)))
        state = _instance(evidence.rows(ENIS, region), target, vpc)
        return _unavailable(route, state) if state else route.decide("unknown", "appliance_route")
    if kind not in _TARGET_KEYS:
        return route.decide("unknown", "unsupported_route_target")
    lookup = _TARGET_KEYS[kind]
    route = replace(route, refs=(*route.refs, (lookup[0], region)))
    row, state = _target(evidence, region, lookup, target)
    if state:
        return _unavailable(route, state)
    if kind == "pcx":
        status = row.get("Status")
        state = _status(status.get("Code") if isinstance(status, Mapping) else None, {"active"})
        return _unavailable(route, state) if state else _peering(route, row, region, vpc, peer)
    if kind in ("igw", "eigw", "vgw"):
        state = _attachment(row, vpc, "VpcAttachments" if kind == "vgw" else "Attachments")
        if state:
            return _unavailable(route, state)
    if kind not in ("igw", "eigw"):
        state = _status(
            row.get("Status" if kind == "eni" else "State"),
            {"in-use"} if kind == "eni" else {"available"},
        )
        if state:
            return _unavailable(route, state)
    if kind in ("eni", "nat", "vpce"):
        if not text(row.get("VpcId")):
            return route
        if row["VpcId"] != vpc:
            return route.decide("block", "wrong_route_target")
    if kind == "eni" and (instance := route.detail.get("instance")):
        attachment = row.get("Attachment")
        if not isinstance(attachment, Mapping) or attachment.get("InstanceId") != instance:
            return route.decide("block", "deleted_route_target")
    if kind in ("tgw", "vgw", "vpce", "eni"):
        limit = {
            "tgw": "transit_gateway",
            "vgw": "vpn_or_direct_connect",
            "vpce": "vpc_endpoint",
            "eni": "appliance_route",
        }[kind]
        return route.decide("unknown", limit)
    if kind == "igw" and mode in ("ingress", "egress", "nat_exit"):
        return route.decide("allow", "internet_gateway")
    if kind == "eigw" and mode == "ingress":
        return route.decide("block", "egress_only_ingress")
    if kind == "eigw" and mode == "egress" and address.version == 6:
        return route.decide("allow", "egress_only_gateway")
    if kind == "nat" and mode == "egress" and address.version == 4:
        if row.get("ConnectivityType") == "private":
            return route.decide("block", "private_nat")
        addresses = records(row.get("NatGatewayAddresses"))
        if row.get("ConnectivityType") != "public" or addresses is None:
            return route
        if not any(
            (public := ip(item.get("PublicIp"))) is not None
            and public.version == 4
            and item.get("Status", "succeeded") == "succeeded"
            for item in addresses
        ):
            return route.decide("block", "no_public_address")
        if not text(row.get("SubnetId")):
            return route  # This calculation needs a saved subnet for a zonal NAT.
        return replace(route.decide("allow", "nat_gateway"), nat=row)
    return route.decide("block", "wrong_route_target")


def inspect_table_routes(evidence, region, table):
    """Inspect configured routes individually, without making a path reachability claim."""
    vpc = table.get("VpcId")
    for row in records(table.get("Routes")) or ():
        destination = next(
            (
                text(row.get(key))
                for key in (
                    "DestinationCidrBlock",
                    "DestinationIpv6CidrBlock",
                    "DestinationPrefixListId",
                )
                if text(row.get(key))
            ),
            "",
        )
        base = Route(detail={"table": table.get("RouteTableId")}, refs=((ROUTES, region),))
        route, kind, target = _decode_route(base, row, destination, {}, None)
        state = route.detail["state"]
        if state == "blackhole":
            # A blackhole alone does not establish that its target is absent.
            probe = replace(base, detail={"table": table.get("RouteTableId")})
            route, kind, target = _decode_route(
                probe, {**row, "State": "active"}, destination, {}, None
            )
            route.detail["state"] = state
        address = network(destination)
        result = _check_hop(
            evidence,
            region,
            vpc,
            route,
            kind,
            target,
            address,
            None,
            "egress" if address is not None else None,
        )
        egress = None
        if state == "active" and kind in ("igw", "eigw", "nat"):
            if address is None and result.rule != "deleted_route_target":
                egress = "unknown"
            elif result.rule == "nat_gateway":
                exit_route = _hop(evidence, region, result.nat, address, mode="nat_exit")
                result = replace(
                    result, refs=tuple(dict.fromkeys((*result.refs, *exit_route.refs)))
                )
                if exit_route.rule == "internet_gateway":
                    egress = "nat"
                elif exit_route.action == "unknown":
                    egress = "unknown"
            elif result.action == "allow":
                egress = kind
            elif result.action == "unknown":
                egress = "unknown"
        yield result, egress


def subnet_tier(egress):
    """Classify by configured internet routes, never by tags or assigned addresses."""
    if "igw" in egress:
        return "public"
    if "unknown" in egress:
        return "unknown"
    if "eigw" in egress:
        return "egress_only"  # IPv6 egress without a public or NAT tier.
    return "private" if "nat" in egress else "isolated"


def between(evidence, src_region, dst_region, source, destination, src_ip, dst_ip):
    left, right = (src_region, source["VpcId"]), (dst_region, destination["VpcId"])
    forward = _hop(evidence, src_region, source, dst_ip, peer=right)
    reverse = _hop(evidence, dst_region, destination, src_ip, peer=left)
    if (
        forward.rule == reverse.rule == "peering"
        and forward.detail["target"] != reverse.detail["target"]
    ):
        reverse = reverse.decide("block", "wrong_route_target")
    return (("forward", forward), ("return", reverse))


def service_range(evidence, region, eni, remote, service, *, ingress):
    direction = "return" if ingress else "forward"
    return ((direction, _hop(evidence, region, eni, remote, service=service)),)


def _public_ipv4(eni, address):
    rows = records(eni.get("PrivateIpAddresses", ())) or ()
    candidates = [row for row in rows if ip(row.get("PrivateIpAddress")) == address]
    if ip(eni.get("PrivateIpAddress")) == address:
        candidates.append(eni)
    public = set()
    for row in candidates:
        association = row.get("Association", {})
        if not isinstance(association, Mapping):
            return None, "unknown"
        if "PublicIp" in association:
            mapped = ip(association["PublicIp"])
            if mapped is None or mapped.version != 4:
                return None, "unknown"
            public.add(mapped)
    if len(public) > 1:
        return None, "unknown"
    return (public.pop(), None) if public else (None, "block")


def public_ipv6(evidence, region, eni, address):
    # Private IPv6 ranges can use GUA space; the address alone cannot establish
    # publicness. The subnet listing preserves AWS's public/private attribute.
    if not address.is_global or address not in network("2000::/3"):
        return None, "block"
    subnet, state = _target(evidence, region, (SUBNETS, "SubnetId"), eni["SubnetId"])
    if state or subnet.get("VpcId") != eni["VpcId"]:
        return None, "unknown"
    associations = records(subnet.get("Ipv6CidrBlockAssociationSet"))
    if associations is None:
        return None, "unknown"
    matches = []
    for association in associations:
        cidr = network(association.get("Ipv6CidrBlock"))
        if cidr is None or cidr.version != 6:
            return None, "unknown"
        if address in cidr:
            state = association.get("Ipv6CidrBlockState", {"State": "associated"})
            if not isinstance(state, Mapping) or state.get("State") != "associated":
                return None, "unknown"
            matches.append(association.get("Ipv6AddressAttribute"))
    if matches == ["public"]:
        return address, None
    return (None, "block") if matches == ["private"] else (None, "unknown")


def internet(evidence, region, eni, local_ip, remote, *, ingress, ipv4_address=_public_ipv4):
    """Return the route rows, any intermediate NAT, and the visible ENI address."""
    direction = "return" if ingress else "forward"
    route = _hop(evidence, region, eni, remote, mode="ingress" if ingress else "egress")
    visible = local_ip
    hops = [(direction, route)]
    if ingress or route.rule in ("internet_gateway", "egress_only_gateway"):
        if local_ip.version == 4:
            public, state = ipv4_address(eni, local_ip)
            refs = ((ENIS, region),)
        else:
            public, state = public_ipv6(evidence, region, eni, local_ip)
            refs = ((ENIS, region), (SUBNETS, region))
        hops[0] = (direction, replace(route, refs=(*route.refs, *refs)))
        if public is not None:
            visible = public
        if state:
            rule = "no_public_address" if state == "block" else "missing_evidence"
            hops.append((direction, Route(state, rule, {"interface": eni["NetworkInterfaceId"]})))
    if route.nat is not None:
        hops.append((direction, _hop(evidence, region, route.nat, remote, mode="nat_exit")))
    return hops, route.nat, visible
