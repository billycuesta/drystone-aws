"""Inventory configured inter-network connections, not end-to-end paths."""

import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import reduce
from operator import or_

from drystone.core.evidence import CollectionStatus
from drystone.facts.network_paths.endpoints import PEERS, ROUTES, TGWS, VGWS, records, text

FACT = "drystone.facts.segmentation_connections:external_connections"
VPCS = "ec2/vpcs"
TGW_VPCS = "ec2/transit_gateway_vpc_attachments"
TGW_ATTACHMENTS = "ec2/transit_gateway_attachments"
TGW_TABLES = "ec2/transit_gateway_route_tables"
VPNS = "ec2/vpn_connections"
CUSTOMER_GATEWAYS = "ec2/customer_gateways"
DX_CONNECTIONS = "directconnect/connections"
DX_INTERFACES = "directconnect/virtual_interfaces"
DX_GATEWAYS = "directconnect/gateways"
SERVICES = "ec2/vpc_endpoint_service_configurations"
BALANCERS = "elbv2/endpoint_service_load_balancers"
SOURCE_KEYS = (
    VPCS,
    ROUTES,
    PEERS,
    TGWS,
    TGW_VPCS,
    TGW_ATTACHMENTS,
    TGW_TABLES,
    VGWS,
    VPNS,
    CUSTOMER_GATEWAYS,
    DX_CONNECTIONS,
    DX_INTERFACES,
    SERVICES,
    BALANCERS,
    DX_GATEWAYS,
)


def _mapping(value):
    return value if isinstance(value, Mapping) else {}


def _get(row, key):
    return text(row.get(key))


def _account(value):
    return value if isinstance(value, str) and re.fullmatch(r"[0-9]{12}", value) else ""


def _account_from_arn(value):
    parts = value.split(":", 5)
    return _account(parts[4]) if len(parts) == 6 and parts[0] == "arn" else _account(value)


def _first(row, *fields):
    return next((value for field in fields if (value := _get(row, field))), "")


def _index(rows, identity):
    return {row[identity]: row for row in rows if _get(row, identity)}


def _rows(view, key, region):
    saved = view.get((key, region))
    if saved and saved[0].status == CollectionStatus.collected:
        return records(saved[0].data)
    return None


@dataclass(frozen=True)
class _Link:
    """The known local VPCs of a relationship and the evidence that supports it."""

    local: frozenset[tuple[str, str]] = frozenset()
    refs: frozenset[tuple[str, str]] = frozenset()

    def __or__(self, other):
        return _Link(self.local | other.local, self.refs | other.refs)


def _links(values):
    return reduce(or_, values, _Link())


def _destination(route):
    return _first(
        route,
        "DestinationCidrBlock",
        "DestinationIpv6CidrBlock",
        "DestinationPrefixListId",
        "PrefixListId",
    )


class _Regional:
    def __init__(self, view, region, account_id):
        self.region = region
        self.account_id = account_id
        self.data = {key: _rows(view, key, region) for key in SOURCE_KEYS if key != DX_GATEWAYS}
        self.vpcs = self.index(VPCS, "VpcId")
        self.transit = self.index(TGWS, "TransitGatewayId")
        self.vpn_gateways = self.index(VGWS, "VpnGatewayId")
        self.customer_gateways = self.index(CUSTOMER_GATEWAYS, "CustomerGatewayId")
        self.balancers = self.index(BALANCERS, "LoadBalancerArn")
        self.attachments = {
            key: (TGW_ATTACHMENTS, row)
            for key, row in self.index(TGW_ATTACHMENTS, "TransitGatewayAttachmentId").items()
        }
        for key, row in self.index(TGW_VPCS, "TransitGatewayAttachmentId").items():
            self.attachments.setdefault(key, (TGW_VPCS, row))
        self.by_tgw = defaultdict(list)
        self.ingress = defaultdict(list)
        for key, row in self.attachments.values():
            local = self.attachment_link(key, row)
            if tgw := _get(row, "TransitGatewayId"):
                self.by_tgw[tgw].append(local)
            assoc = _mapping(row.get("Association"))
            if _get(assoc, "State") == "associated" and (
                table := _get(assoc, "TransitGatewayRouteTableId")
            ):
                self.ingress[table].append(local)
        self.routes = defaultdict(list)
        for table in self.rows(ROUTES):
            if not _get(table, "RouteTableId"):
                continue
            for route in records(table.get("Routes")) or ():
                target = _first(route, "VpcPeeringConnectionId", "TransitGatewayId", "GatewayId")
                if target.startswith(("pcx-", "tgw-", "vgw-")):
                    self.routes[target].append((table, route))

    def rows(self, key):
        return self.data[key] or ()

    def index(self, key, identity):
        return _index(self.rows(key), identity)

    def link(self, key, vpcs=()):
        return _Link(
            frozenset((self.region, vpc) for vpc in vpcs if vpc), frozenset({(key, self.region)})
        )

    def owned_vpc(self, identifier, owner):
        if not identifier:
            return _Link()
        if owner and self.account_id:
            return (
                _Link(frozenset({(self.region, identifier)}))
                if owner == self.account_id
                else _Link()
            )
        return self.link(VPCS, (identifier,)) if identifier in self.vpcs else _Link()

    def attachment_link(self, key, row):
        vpc = (
            _get(row, "VpcId")
            if key == TGW_VPCS
            else _get(row, "ResourceId")
            if row.get("ResourceType") == "vpc"
            else ""
        )
        return self.link(key) | self.owned_vpc(vpc, _first(row, "VpcOwnerId", "ResourceOwnerId"))

    def tgw_vpcs(self, identifier):
        return _links(self.by_tgw.get(identifier, ()))

    def vgw_vpcs(self, identifier):
        row = self.vpn_gateways.get(identifier)
        if row is None:
            return _Link()
        return self.link(
            VGWS,
            (_get(attachment, "VpcId") for attachment in records(row.get("VpcAttachments")) or ()),
        )

    def route_targets(self):
        for table in self.rows(TGW_TABLES):
            for route in records(table.get("Routes")) or ():
                targets = records(route.get("TransitGatewayAttachments")) or ()
                for target in targets or ({},):
                    attachment = _get(target, "TransitGatewayAttachmentId")
                    key, info = self.attachments.get(attachment, (TGW_ATTACHMENTS, {}))
                    local = self.attachment_link(key, info) if info else _Link()
                    yield table, route, target, info, local


class _Connections:
    def __init__(self, regions, region_filter, vpc_filter):
        self.regions = regions
        self.region_filter = region_filter
        self.vpc_filter = vpc_filter
        self.rows = []

    def emit(self, kind, region, link, *, scope=None, related_regions=(), **values):
        if self.region_filter and self.region_filter not in (
            related_regions if region == "global" else (region,)
        ):
            return
        visible = link.local if scope is None else scope
        if self.vpc_filter is not None and not any(vpc == self.vpc_filter for _, vpc in visible):
            return
        many_vpcs = len(link.local) > 4 and kind in _VPC_DETAILS
        local = ", ".join(sorted({vpc for _, vpc in link.local})) if len(link.local) <= 4 else ""
        refs = tuple(sorted(link.refs))
        self.rows.append(
            {
                "kind": kind,
                "region": region,
                "vpc": "",
                "values": {"local": local, "many_vpcs": many_vpcs, **values},
                "evidence_keys": refs,
            }
        )
        if many_vpcs:
            for location, vpc in sorted(link.local):
                self.rows.append(
                    {
                        "kind": "connection_vpc",
                        "region": region,
                        "vpc": vpc,
                        "values": {"entity": values["entity"], "location": location},
                        "evidence_keys": refs,
                    }
                )

    def listing_gap(self, region, link, row, field, entity, **scope):
        status = _get(row, f"{field}Status")
        if status != "collected" or records(row.get(field)) is None:
            self.emit(
                "connection_gap",
                region,
                link,
                entity=entity,
                listing=field,
                state=status if status and status != "collected" else "unknown",
                **scope,
            )

    def vpc_routes(self, region, entity, target, link):
        for table, route in region.routes.get(target, ()):
            vpc = _get(table, "VpcId")
            self.emit(
                "connection_route",
                region.region,
                _Link(refs=link.refs) | region.link(ROUTES, (vpc,)),
                entity=entity,
                table=table["RouteTableId"],
                destination=_destination(route),
                target=target,
                state=_get(route, "State"),
            )

    def peering(self):
        # Cross-region peerings can appear in both regional lists. Display them in each
        # known local region; prefer its own listing when both sides were captured.
        observed = defaultdict(dict)
        for region in self.regions.values():
            for identifier, row in region.index(PEERS, "VpcPeeringConnectionId").items():
                observed[identifier][region.region] = row
        for identifier, copies in observed.items():
            for source, row in copies.items():
                sides = tuple(
                    _mapping(row.get(field)) for field in ("RequesterVpcInfo", "AccepterVpcInfo")
                )
                link = self.regions[source].link(PEERS)
                for side in sides:
                    side_region = _get(side, "Region")
                    owner, vpc = _account(side.get("OwnerId")), _get(side, "VpcId")
                    if side_region in self.regions:
                        link |= self.regions[side_region].owned_vpc(vpc, owner)
                    elif not side_region:
                        link |= _links(
                            region.owned_vpc(vpc, "")
                            for region in self.regions.values()
                            if vpc in region.vpcs
                            and (not owner or not region.account_id or owner == region.account_id)
                        )
                locations = {where for where, _ in link.local} | {source}
                for location in sorted(locations):
                    if copies.get(location) is not None and location != source:
                        continue
                    self.emit(
                        "peer",
                        location,
                        link,
                        entity=identifier,
                        state=_get(_mapping(row.get("Status")), "Code"),
                    )
                    for role, side in zip(("requester", "accepter"), sides, strict=True):
                        self.emit(
                            "peer_side",
                            location,
                            link,
                            entity=identifier,
                            role=role,
                            network=_get(side, "VpcId"),
                            account=_account(side.get("OwnerId")),
                            location=_get(side, "Region"),
                        )
                        cidrs = {_get(side, "CidrBlock")} | {
                            _get(cidr, field)
                            for key, field in (
                                ("CidrBlockSet", "CidrBlock"),
                                ("Ipv6CidrBlockSet", "Ipv6CidrBlock"),
                            )
                            for cidr in records(side.get(key)) or ()
                        }
                        for cidr in sorted(cidrs - {""}):
                            self.emit(
                                "peer_cidr",
                                location,
                                link,
                                entity=identifier,
                                network=_get(side, "VpcId"),
                                destination=cidr,
                            )
                    self.vpc_routes(self.regions[location], identifier, identifier, link)

    def transit(self, region):
        for identifier, row in region.transit.items():
            link = region.link(TGWS) | region.tgw_vpcs(identifier)
            self.emit(
                "transit_gateway",
                region.region,
                link,
                entity=identifier,
                account=_account(row.get("OwnerId")),
                state=_get(row, "State"),
            )
            self.vpc_routes(region, identifier, identifier, link)
        for identifier, (key, row) in region.attachments.items():
            gateway = _get(row, "TransitGatewayId")
            local = region.attachment_link(key, row)
            joined = region.tgw_vpcs(gateway)
            assoc = _mapping(row.get("Association"))
            self.emit(
                "transit_attachment",
                region.region,
                _Link(local.local, local.refs | joined.refs),
                scope=local.local | joined.local,
                entity=identifier,
                gateway=gateway,
                account=_account(_first(row, "ResourceOwnerId", "VpcOwnerId")),
                owner=_account(row.get("TransitGatewayOwnerId")),
                resource=_first(row, "ResourceId", "VpcId"),
                resource_type=_get(row, "ResourceType") or ("vpc" if key == TGW_VPCS else ""),
                table=_get(assoc, "TransitGatewayRouteTableId"),
                association_state=_get(assoc, "State"),
                state=_get(row, "State"),
            )
        # Include VPC routes to gateways not returned by DescribeTransitGateways (e.g. shared).
        for gateway in region.routes.keys() - region.transit.keys():
            if gateway.startswith("tgw-"):
                self.vpc_routes(region, gateway, gateway, _Link())
        routes = list(region.route_targets())
        by_table = defaultdict(list)
        for table, _route, _target, _info, local in routes:
            by_table[_get(table, "TransitGatewayRouteTableId")].append(local)
        for table in region.rows(TGW_TABLES):
            if not (identifier := _get(table, "TransitGatewayRouteTableId")):
                continue
            base = region.link(TGW_TABLES) | _links(region.ingress.get(identifier, ()))
            destinations = _links(by_table[identifier])
            scope = base.local | destinations.local
            link = _Link(base.local, base.refs | destinations.refs)
            self.emit(
                "transit_table",
                region.region,
                link,
                scope=scope,
                entity=identifier,
                gateway=_get(table, "TransitGatewayId"),
                state=_get(table, "State"),
            )
            self.listing_gap(region.region, link, table, "Routes", identifier, scope=scope)
        for table, route, target, info, local in routes:
            identifier = _get(table, "TransitGatewayRouteTableId")
            ingress = _links(region.ingress.get(identifier, ()))
            link = region.link(TGW_TABLES) | ingress | local
            self.emit(
                "tgw_route",
                region.region,
                link,
                entity=identifier,
                destination=_destination(route),
                target=_get(target, "TransitGatewayAttachmentId"),
                resource=_get(target, "ResourceId") or _first(info, "ResourceId", "VpcId"),
                account=_account(_first(info, "ResourceOwnerId", "VpcOwnerId")),
                state=_get(route, "State"),
                route_type=_get(route, "Type"),
                announcement=_get(route, "TransitGatewayRouteTableAnnouncementId"),
            )
        return routes

    def attached_tgw_routes(self, region, routes, identifier, resource, resource_type, link):
        for table, route, target, info, attachment_link in routes:
            target_type = _get(target, "ResourceType") or _get(info, "ResourceType")
            if (
                resource
                and target_type == resource_type
                and resource == (_get(target, "ResourceId") or _get(info, "ResourceId"))
            ):
                table_id = _get(table, "TransitGatewayRouteTableId")
                self.emit(
                    "connection_route",
                    region.region,
                    link
                    | attachment_link
                    | region.link(TGW_TABLES)
                    | _links(region.ingress.get(table_id, ())),
                    entity=identifier,
                    table=table_id,
                    destination=_destination(route),
                    target=_get(target, "TransitGatewayAttachmentId"),
                    state=_get(route, "State"),
                )

    def vpn(self, region, routes):
        for identifier, row in region.index(VPNS, "VpnConnectionId").items():
            vgw, tgw, cgw = (
                _get(row, field)
                for field in ("VpnGatewayId", "TransitGatewayId", "CustomerGatewayId")
            )
            link = region.link(VPNS) | region.vgw_vpcs(vgw) | region.tgw_vpcs(tgw)
            customer = region.customer_gateways.get(cgw)
            if customer is not None:
                link |= region.link(CUSTOMER_GATEWAYS)
            self.emit(
                "vpn",
                region.region,
                link,
                entity=identifier,
                gateway=vgw or tgw,
                customer=cgw,
                address=_get(customer or {}, "IpAddress"),
                state=_get(row, "State"),
            )
            options = _mapping(row.get("Options"))
            for field in (
                "LocalIpv4NetworkCidr",
                "LocalIpv6NetworkCidr",
                "RemoteIpv4NetworkCidr",
                "RemoteIpv6NetworkCidr",
            ):
                if cidr := _get(options, field):
                    self.emit(
                        "vpn_network",
                        region.region,
                        link,
                        entity=identifier,
                        side="local" if field.startswith("Local") else "remote",
                        destination=cidr,
                    )
            for route in records(row.get("Routes")) or ():
                self.emit(
                    "vpn_static_route",
                    region.region,
                    link,
                    entity=identifier,
                    destination=_destination(route),
                    state=_get(route, "State"),
                )
            self.vpc_routes(region, identifier, vgw, link)
            self.attached_tgw_routes(region, routes, identifier, identifier, "vpn", link)

    def private_link(self, region):
        for identifier, row in region.index(SERVICES, "ServiceId").items():
            arns = {
                arn
                for field in ("NetworkLoadBalancerArns", "GatewayLoadBalancerArns")
                for arn in (row.get(field) if isinstance(row.get(field), (list, tuple)) else ())
                if isinstance(arn, str)
            }
            base = region.link(SERVICES)
            if arns and region.data[BALANCERS] is not None:
                base |= region.link(BALANCERS)
            link = base | _links(
                region.link(BALANCERS, (_get(region.balancers[arn], "VpcId"),))
                for arn in arns
                if arn in region.balancers
            )
            acceptance = row.get("AcceptanceRequired")
            self.emit(
                "private_link",
                region.region,
                link,
                entity=identifier,
                state=_get(row, "ServiceState"),
                acceptance=acceptance if type(acceptance) is bool else None,
            )
            for arn in sorted(arns):
                self.emit(
                    "private_link_balancer",
                    region.region,
                    base | region.link(BALANCERS, (_get(region.balancers[arn], "VpcId"),))
                    if arn in region.balancers
                    else base,
                    scope=link.local,
                    entity=identifier,
                    balancer=arn,
                    account=_account_from_arn(arn),
                )
            principals = records(row.get("AllowedPrincipals"))
            self.listing_gap(region.region, link, row, "AllowedPrincipals", identifier)
            if principals == [] or principals == ():
                if _get(row, "AllowedPrincipalsStatus") == "collected":
                    self.emit("private_link_no_principals", region.region, link, entity=identifier)
            for allowed in principals or ():
                if principal := _get(allowed, "Principal"):
                    self.emit(
                        "private_link_principal",
                        region.region,
                        link,
                        entity=identifier,
                        principal=principal,
                        principal_type=_get(allowed, "PrincipalType"),
                        account=_account_from_arn(principal),
                    )

    def direct_connect(self, gateway_rows, tgw_routes):
        gateways = _index(gateway_rows, "directConnectGatewayId")
        gateway_links = {}
        associations = defaultdict(list)
        vif_gateways = defaultdict(set)
        gateway_regions = defaultdict(set)
        source = _Link(refs=frozenset({(DX_GATEWAYS, "global")}))
        for identifier, gateway in gateways.items():
            for row in records(gateway.get("Associations")) or ():
                network = _mapping(row.get("associatedGateway"))
                core = _mapping(row.get("associatedCoreNetwork"))
                target = _get(network, "id") or _get(row, "virtualGatewayId") or _get(core, "id")
                kind = _get(network, "type") or (
                    "virtualPrivateGateway" if row.get("virtualGatewayId") else ""
                )
                location = _get(network, "region") or _get(row, "virtualGatewayRegion")
                owner = _account(
                    _get(network, "ownerAccount")
                    or _get(row, "virtualGatewayOwnerAccount")
                    or _get(core, "ownerAccount")
                )
                link = source
                if location in self.regions:
                    region = self.regions[location]
                    gateway_regions[identifier].add(location)
                    if kind == "virtualPrivateGateway" and (
                        not owner or not region.account_id or owner == region.account_id
                    ):
                        link |= region.vgw_vpcs(target)
                    elif kind == "transitGateway":
                        link |= region.tgw_vpcs(target)
                associations[identifier].append((row, link, target, location, owner, kind))
            gateway_links[identifier] = source | _links(
                link for _, link, *_ in associations[identifier]
            )
            for attachment in records(gateway.get("Attachments")) or ():
                location = _get(attachment, "virtualInterfaceRegion")
                if location:
                    gateway_regions[identifier].add(location)
                if vif := _get(attachment, "virtualInterfaceId"):
                    vif_gateways[vif].add(identifier)

        for region in self.regions.values():
            connection_links = defaultdict(list)
            for identifier, row in region.index(DX_INTERFACES, "virtualInterfaceId").items():
                if _get(row, "region") not in ("", region.region):
                    # DescribeVirtualInterfaces can return VIFs outside its client region.
                    continue
                vgw = _get(row, "virtualGatewayId")
                dxgw = _get(row, "directConnectGatewayId")
                if not dxgw and len(vif_gateways[identifier]) == 1:
                    dxgw = next(iter(vif_gateways[identifier]))
                link = (
                    region.link(DX_INTERFACES)
                    | region.vgw_vpcs(vgw)
                    | gateway_links.get(dxgw, _Link())
                )
                gateway_regions[dxgw].add(region.region)
                conn = _get(row, "connectionId")
                if conn:
                    connection_links[conn].append(link)
                self.emit(
                    "dx_interface",
                    region.region,
                    link,
                    entity=identifier,
                    connection=conn,
                    gateway=vgw or dxgw,
                    account=_account(row.get("ownerAccount")),
                    state=_get(row, "virtualInterfaceState"),
                    interface_type=_get(row, "virtualInterfaceType"),
                    address=_get(row, "customerAddress"),
                    asn=row.get("asnLong") or row.get("asn"),
                )
                self.dx_prefixes(
                    region.region, link, identifier, row, "routeFilterPrefixes", "dx_filter_prefix"
                )
                self.vpc_routes(region, identifier, vgw, link)
            for identifier, row in region.index(DX_CONNECTIONS, "connectionId").items():
                link = region.link(DX_CONNECTIONS) | _links(connection_links[identifier])
                self.emit(
                    "dx_connection",
                    region.region,
                    link,
                    entity=identifier,
                    account=_account(row.get("ownerAccount")),
                    state=_get(row, "connectionState"),
                )

        for identifier, row in gateways.items():
            link = gateway_links[identifier]
            related = gateway_regions[identifier]
            self.emit(
                "dx_gateway",
                "global",
                link,
                related_regions=related,
                entity=identifier,
                account=_account(row.get("ownerAccount")),
                state=_get(row, "directConnectGatewayState"),
            )
            for field in ("Associations", "Attachments"):
                self.listing_gap("global", link, row, field, identifier, related_regions=related)
            for attachment in records(row.get("Attachments")) or ():
                location = _get(attachment, "virtualInterfaceRegion")
                self.emit(
                    "dx_attachment",
                    "global",
                    link,
                    related_regions=related,
                    entity=identifier,
                    interface=_get(attachment, "virtualInterfaceId"),
                    location=location,
                    account=_account(attachment.get("virtualInterfaceOwnerAccount")),
                    state=_get(attachment, "attachmentState"),
                    interface_type=_get(attachment, "attachmentType"),
                )
            for association, target_link, target, location, owner, kind in associations[identifier]:
                assoc_id = _get(association, "associationId")
                self.emit(
                    "dx_association",
                    "global",
                    target_link,
                    related_regions=related,
                    entity=identifier,
                    association_id=assoc_id,
                    network=target,
                    location=location,
                    account=owner,
                    resource_type=kind,
                    state=_get(association, "associationState"),
                )
                self.dx_prefixes(
                    "global",
                    target_link,
                    assoc_id,
                    association,
                    "allowedPrefixesToDirectConnectGateway",
                    "dx_allowed_prefix",
                    related_regions=related,
                )
                if kind == "virtualPrivateGateway" and location in self.regions:
                    self.vpc_routes(self.regions[location], identifier, target, target_link)
            # Direct Connect gateway attachments can appear as actual TGW route targets.
            for region in self.regions.values():
                self.attached_tgw_routes(
                    region,
                    tgw_routes[region.region],
                    identifier,
                    identifier,
                    "direct-connect-gateway",
                    source,
                )

    def dx_prefixes(self, region, link, entity, row, field, kind, **scope):
        for prefix in records(row.get(field)) or ():
            if cidr := _get(prefix, "cidr"):
                self.emit(kind, region, link, entity=entity, destination=cidr, **scope)


# Expand long VPC lists on their own bounded, cited rows.
_VPC_DETAILS = frozenset(
    {
        "peer",
        "transit_gateway",
        "transit_attachment",
        "transit_table",
        "vpn",
        "dx_connection",
        "dx_interface",
        "dx_gateway",
        "dx_association",
        "private_link",
    }
)


def external_connections(
    view, *, regions=None, region_filter=None, vpc_filter=None, account_id=None
):
    # Joins can cross confirmed regions, but only selected regional observations are shown.
    scope = sorted(
        set(regions)
        if regions is not None
        else {region for _, region in view if region != "global"}
    )
    regional = {region: _Regional(view, region, account_id) for region in scope}
    connections = _Connections(regional, region_filter, vpc_filter)
    gateways = _rows(view, DX_GATEWAYS, "global")
    selected = [
        region
        for region in regional.values()
        if region_filter is None or region.region == region_filter
    ]
    coverage = [
        {
            "region": region.region,
            "values": {"unknown": tuple(key for key, rows in region.data.items() if rows is None)},
            "evidence_keys": tuple((key, region.region) for key in region.data),
        }
        for region in selected
    ]
    if selected or region_filter is None:
        coverage.append(
            {
                "region": "global",
                "values": {"unknown": (DX_GATEWAYS,) if gateways is None else ()},
                "evidence_keys": ((DX_GATEWAYS, "global"),),
            }
        )
    connections.peering()
    tgw_routes = {}
    for region in regional.values():
        tgw_routes[region.region] = connections.transit(region)
        connections.vpn(region, tgw_routes[region.region])
        connections.private_link(region)
    connections.direct_connect(gateways or (), tgw_routes)
    rows = sorted(
        connections.rows,
        key=lambda row: (
            row["region"],
            row["values"]["entity"],
            row["kind"],
            repr(row["values"]),
            row["evidence_keys"],
        ),
    )
    return {
        "counts": dict(Counter(row["kind"] for row in rows)),
        "rows": rows,
        "coverage": coverage,
        "not_applicable": None,
    }
