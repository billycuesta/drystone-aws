"""Classify security group rules and index their saved interface associations."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import collapse_addresses

from drystone.facts.network_paths import ports
from drystone.facts.network_paths.endpoints import (
    ENIS,
    LAMBDA,
    _attribution,
    _lambda_matches,
    group_ids,
    records,
    text,
)
from drystone.facts.network_paths.layers import (
    _GROUPLESS_INTERFACE_TYPES,
    TRANSPORT,
    protocol_number,
)
from drystone.facts.network_paths.routing import network

GROUP_INVENTORY = "inventory/ec2_security_groups"


def with_security_group_inventory(view, inventory):
    """Use only the full capture's verified inventory link, not the combined view."""
    sources = {ref: source for ref, source in view.items() if ref[0] != GROUP_INVENTORY}
    if inventory.snapshot:
        sources.update(
            ((GROUP_INVENTORY, source.region), (source.entry, inventory.snapshot))
            for source in inventory.regions
            if source.entry is not None
        )
    return sources


def inventory_groups(data):
    return records(data.get("resources")) if isinstance(data, Mapping) else None


class GroupAttachments:
    def __init__(self, interfaces):
        self.by_group = defaultdict(list)
        self.complete = interfaces is not None
        for eni in interfaces or ():
            interface_type = text(eni.get("InterfaceType"))
            if interface_type in _GROUPLESS_INTERFACE_TYPES:
                continue
            ids = group_ids(records(eni.get("Groups")))
            if ids == frozenset() and interface_type == "network_load_balancer":
                continue
            if not ids:
                self.complete = False
            for identifier in sorted(ids or ()):
                self.by_group[identifier].append(eni)

    def count(self, group):
        return len(self.by_group[group]) if self.complete else None

    def resources(self, evidence, region, eni):
        identity, _ = _attribution(eni, region)
        if identity:
            yield identity[1], {ENIS}
            return
        names = set()
        if eni.get("InterfaceType") == "lambda":
            for row in evidence.rows(LAMBDA, region) or ():
                name = text(row.get("FunctionName"))
                if name and _lambda_matches(row.get("VpcConfig"), eni):
                    names.add(name)
        for name in sorted(names):
            yield name, {ENIS, LAMBDA}
        if not names:
            yield "", {ENIS}


def _prefix_networks(evidence, region, identifier):
    row = evidence.prefix_list(region, identifier)
    entries = records(row.get("Entries")) if row and not row.get("EntriesStatus") else None
    if entries is None:
        return None
    by_version = defaultdict(list)
    for entry in entries:
        cidr = network(entry.get("Cidr"))
        if cidr is None or row.get("AddressFamily") not in (None, f"IPv{cidr.version}"):
            return None
        by_version[cidr.version].append(cidr)
    return tuple(
        cidr for version in sorted(by_version) for cidr in collapse_addresses(by_version[version])
    )


@dataclass(frozen=True)
class GroupRule:
    protocol: int | None
    span: str
    source: str
    prefix: str
    unresolved_prefix: bool
    covers_vpc: bool
    has_cidr: bool
    world: bool
    all_ports: bool
    incomplete: bool

    @property
    def all_protocols(self):
        return self.protocol == -1

    @property
    def broad(self):
        return self.world or self.covers_vpc or self.all_ports or self.all_protocols


def inspect_rule(rule, evidence, region, vpc_networks):
    protocol = protocol_number(rule.get("IpProtocol"))
    bounds = (
        ports.bounds(rule.get("FromPort"), rule.get("ToPort")) if protocol in TRANSPORT else None
    )
    span = ""
    if bounds:
        first, last = bounds[0]
        span = str(first) if first == last else f"{first}–{last}"
    prefix = text(rule.get("PrefixListId"))
    reference = rule.get("ReferencedGroupInfo")
    group = text(reference.get("GroupId")) if isinstance(reference, Mapping) else ""
    cidrs = tuple(text(rule.get(key)) for key in ("CidrIpv4", "CidrIpv6") if rule.get(key))
    networks = tuple(network(cidr) for cidr in cidrs)
    incomplete = protocol is None or (protocol in TRANSPORT and not bounds)
    incomplete |= None in networks or not (prefix or group or cidrs)
    networks = tuple(cidr for cidr in networks if cidr is not None)
    resolved = _prefix_networks(evidence, region, prefix) if prefix else ()
    networks += resolved or ()
    return GroupRule(
        protocol=protocol,
        span=span,
        source=", ".join([*cidrs, *filter(None, (prefix, group))]),
        prefix=prefix,
        unresolved_prefix=resolved is None,
        covers_vpc=any(
            vpc.version == cidr.version and vpc.subnet_of(cidr)
            for vpc in vpc_networks
            for cidr in networks
        ),
        has_cidr=bool(networks),
        world=any(cidr.prefixlen == 0 for cidr in networks),
        all_ports=protocol == -1 or bounds == ports.ALL,
        incomplete=incomplete or (bool(networks) and not vpc_networks),
    )
