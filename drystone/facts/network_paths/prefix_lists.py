"""Match saved prefix lists against an IP, a wildcard, or an exact AWS service name."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network

from .endpoints import records, text

_SERVICE = re.compile(r"(?:cn\.)?com\.amazonaws\.([a-z0-9-]+)\.([a-z0-9-]+(?:\.[a-z0-9-]+)*)")
_NETWORK = (IPv4Network, IPv6Network)


def service_name(name):
    """Return the region and display suffix of a symbolic AWS service selector."""
    match = _SERVICE.fullmatch(name)
    return match.groups() if match else None


@dataclass(frozen=True)
class PrefixMatch:
    detail: dict
    entry: IPv4Network | IPv6Network | None = None
    service: bool = False
    gap: bool = False

    @property
    def matches(self):
        return self.service or self.entry is not None


def match_prefix_list(evidence, region, identifier, address, service):
    detail = {"prefix_list": text(identifier)}
    row = evidence.prefix_list(region, text(identifier))
    if row is None:
        return PrefixMatch(detail, gap=True)
    owner, name = text(row.get("OwnerId")), text(row.get("PrefixListName"))
    if name:
        detail["prefix_list_label"] = name
    if not owner or not name:
        return PrefixMatch(detail, gap=True)
    family = row.get("AddressFamily")
    if owner == "AWS":
        # Never infer membership from an IP, a service-looking ENI or the wildcard internet.
        parts = service_name(name)
        detail["prefix_list_service"] = parts[1] if parts else name
        if service != name:
            return PrefixMatch(detail)
        if family not in (None, "IPv4", "IPv6"):
            return PrefixMatch(detail, gap=True)
        return PrefixMatch(detail, service=family in (None, f"IPv{address.version}"))

    entries = records(row.get("Entries"))
    if entries is None or family not in (None, "IPv4", "IPv6"):
        return PrefixMatch(detail, gap=True)
    best = None
    for entry in entries:
        cidr = text(entry.get("Cidr"))
        try:
            network = ip_network(cidr) if "/" in cidr else None
        except ValueError:
            network = None
        if network is None or family not in (None, f"IPv{network.version}"):
            return PrefixMatch(detail, gap=True)
        if network.version != address.version:
            continue
        matches = (
            address.subnet_of(network) if isinstance(address, _NETWORK) else address in network
        )
        if matches and (
            best is None or (network.prefixlen, cidr) > (best.prefixlen, detail["matching_entry"])
        ):
            best = network
            detail["matching_entry"] = cidr
    return PrefixMatch(detail, entry=best)
