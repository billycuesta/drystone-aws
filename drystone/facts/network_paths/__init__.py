"""Pure, offline network path calculation over one saved AWS snapshot."""

from ipaddress import ip_address, ip_network
from itertools import product

from . import ports
from .endpoints import (
    ENIS,
    EVIDENCE_KEYS,
    NAT_GATEWAY_INTERFACE_TYPES,
    Endpoint,
    Evidence,
    records,
    resolve,
    text,
)
from .layers import TRANSPORT, Protocols, evaluate_address_pair, protocol_number
from .prefix_lists import service_name

__all__ = ["EVIDENCE_KEYS", "InvalidNetworkPathFilter", "network_path"]

BASIS = "Calculated from saved rules, not tested with traffic."


class InvalidNetworkPathFilter(ValueError):
    """The selected protocol and destination-port filter cannot be evaluated."""


def _addresses(eni):
    if eni is None:
        return ip_network("0.0.0.0/0"), ip_network("::/0")
    ips = [
        (eni[key], family)
        for key, family in (("PrivateIpAddress", 4), ("Ipv6Address", 6))
        if key in eni
    ]
    for key, member, family in (
        ("PrivateIpAddresses", "PrivateIpAddress", 4),
        ("Ipv6Addresses", "Ipv6Address", 6),
    ):
        rows = records(eni.get(key, ()))
        if rows is None:
            return ()
        ips.extend((row.get(member), family) for row in rows)
    addresses = set()
    for ip, family in ips:
        try:
            address = ip_address(text(ip))
        except ValueError:
            return ()
        if address.version != family:
            return ()
        addresses.add(address)
    return sorted(addresses, key=lambda a: (a.version, int(a)))


def _summary_ports(allowed):
    result, other = [], []
    named = {1, 6, 17, 47, 50, 51, 58}
    for number, span in sorted(allowed.items()):
        if number in named:
            result.append(Protocols((number,)).display(span))
        else:
            other.append(number)
    if other:
        result.append(Protocols(tuple(other)).display(ports.PORTLESS))
    return result


def _merge_decisions(batch):
    if len(batch) == 1:
        return batch[0][1]
    states = {row["decision"] for _, row in batch}
    return dict(
        batch[0][1],
        decision="unknown"
        if "unknown" in states
        else next(iter(states))
        if len(states) == 1
        else "partial",
        rules=[
            dict(rule, addresses=addresses) for addresses, row in batch for rule in row["rules"]
        ],
        also_evidence=sorted({key for _, row in batch for key in row["also_evidence"]}),
        evidence_refs=[
            {"key": key, "region": region}
            for key, region in dict.fromkeys(
                (ref["key"], ref["region"]) for _, row in batch for ref in row["evidence_refs"]
            )
        ],
    )


def network_path(entries, source, destination, *, protocol=None, port=None):
    """Return a deterministic reachability verdict, with no AWS, DNS or packet probes.

    TCP/UDP port intervals are inclusive. Portless IP protocols have an empty port
    list. A TCP/UDP path needs at least one common client port in 1024–65535 on
    return; this does not assert that a specific client will choose that port.
    The internet represents an unrestricted IPv4 or IPv6 peer, not a sampled host.
    An exact AWS service name represents a symbolic range, not a resource in that service.
    """
    requested = protocol_number(protocol) if protocol is not None else -1
    if requested is None or (
        port is not None and (ports.bounds(port, port) is None or requested not in TRANSPORT | {-1})
    ):
        raise InvalidNetworkPathFilter("Invalid network path protocol or port")
    evidence = Evidence(entries)
    source, destination = source.strip(), destination.strip()

    def symbolic(selector):
        parts = service_name(selector)
        return [Endpoint(parts[0], "aws_service", selector)] if parts else []

    left, right = resolve(evidence, source, destination)
    left, right = left or symbolic(source), right or symbolic(destination)
    cited = {ref for candidate in (*left, *right) for ref in candidate.evidence}
    result = {"basis": BASIS, "verdict": None, "allowed": [], "paths": [], "visibility_limits": []}

    def finish(status, verdict=None, limits=()):
        return dict(
            result,
            status=status,
            verdict=verdict,
            visibility_limits=sorted(limits),
            evidence_keys=[{"key": key, "region": region} for key, region in sorted(cited)],
        )

    result["candidates"] = {
        side: [endpoint.describe() for endpoint in candidates]
        for side, candidates in (("source", left), ("destination", right))
        if len(candidates) > 1
    }
    if result["candidates"]:
        return finish("ambiguous")
    for side, candidates in (("source", left), ("destination", right)):
        if candidates:
            result[side] = candidates[0].describe()
    if any(ep.no_vpc for ep in (*left, *right)):
        return finish("no_vpc")
    if not left or not right:
        cited.update((key, region) for key, region in evidence.entries if key == ENIS)
        return finish("unresolved", "unknown", {"missing_endpoint"})
    src, dst = left[0], right[0]
    remote = {"internet", "aws_service"}
    if src.service in remote and dst.service in remote:
        return finish("calculated", "unknown", {"internet_only"})
    if missing := [ep for ep in (src, dst) if ep.service not in remote and not ep.interfaces]:
        cited.update((ENIS, ep.region) for ep in missing)
        return finish("calculated", "unknown", {"missing_interface"})

    def interfaces(endpoint):
        if endpoint.service in remote:
            return [(endpoint.identifier, None)]
        return [(key, row) for key, (row, _) in sorted(endpoint.interfaces.items())]

    evaluation = evaluate_interface_pairs(
        evidence, src, dst, product(interfaces(src), interfaces(dst)), requested, port
    )
    cited.update(evaluation.pop("evidence_refs"))
    limits = evaluation.pop("visibility_limits")
    result.update(evaluation)
    return finish(
        "calculated",
        "unknown" if limits else "reachable" if result["allowed"] else "unreachable",
        limits,
    )


def evaluate_interface_pairs(
    evidence, src, dst, interface_pairs, requested=-1, port=None, *, evaluate=evaluate_address_pair
):
    """Evaluate already-resolved pairs; each side is an (interface ID, row) tuple."""
    limits, cited = set(), set()
    allowed = {}
    paths = []
    for (src_id, first), (dst_id, last) in interface_pairs:
        path = {
            "source": src_id,
            "destination": dst_id,
            "region": src.region if first is not None else dst.region,
        }
        interface_type = text(last.get("InterfaceType")) if last is not None else ""
        if interface_type in NAT_GATEWAY_INTERFACE_TYPES:
            # This is a property of the destination ENI, not a route or SG decision.
            # No address or route evidence is needed to rule out an initiated connection.
            decision = {
                "layer": "destination_interface",
                "decision": "block",
                "evidence_key": ENIS,
                "also_evidence": [],
                "evidence_refs": [{"key": ENIS, "region": dst.region}],
                "rules": [
                    {
                        "rule": "nat_gateway_accepts_no_inbound",
                        "action": "block",
                        "interface_type": interface_type,
                        "ports": [],
                    }
                ],
            }
            paths.append(
                dict(path, verdict="unreachable", visibility_limits=[], decisions=[decision])
            )
            continue
        enis = [row for row in (first, last) if row is not None]
        local_limit = None
        if any(not text(row.get("VpcId")) for row in enis):
            local_limit = "missing_evidence"
        elif any(
            not text(row.get("SubnetId")) or row.get("Status") in ("available", "associated")
            for row in enis
        ):
            local_limit = "missing_interface"
        elif src_id == dst_id and src.region == dst.region:
            local_limit = "same_interface"
        src_ips, dst_ips = _addresses(first), _addresses(last)
        if local_limit is None and not (src_ips and dst_ips):
            local_limit = "missing_address"
        if local_limit:
            limits.add(local_limit)
            paths.append(
                dict(path, verdict="unknown", visibility_limits=[local_limit], decisions=[])
            )
            continue
        pairs = [(a, b) for a, b in product(src_ips, dst_ips) if a.version == b.version]
        if requested in (1, 58):
            pairs = [(a, b) for a, b in pairs if a.version == (4 if requested == 1 else 6)]
        if not pairs:
            paths.append(
                dict(path, verdict="unreachable", decisions=[], reason="no_common_address_family")
            )
            continue
        layers, addresses, pair_limits = {}, [], set()
        for src_ip, dst_ip in pairs:
            paths_allowed, decisions, visibility, shown = evaluate(
                evidence,
                src.region,
                dst.region,
                first,
                last,
                src_ip,
                dst_ip,
                requested,
                port,
                src_service=src.identifier if src.service == "aws_service" else None,
                dst_service=dst.identifier if dst.service == "aws_service" else None,
            )
            pair_limits.update(visibility)
            for proto, span in paths_allowed:
                for number in proto.numbers:
                    allowed[number] = ports.union(allowed.get(number, ()), span)
            address_pair = list(shown)
            addresses.append(
                {
                    "addresses": address_pair,
                    "allowed": [proto.display(span) for proto, span in paths_allowed],
                }
            )
            for decision in decisions:
                cited.update((ref["key"], ref["region"]) for ref in decision["evidence_refs"])
                layers.setdefault(decision["layer"], []).append((address_pair, decision))
        limits.update(pair_limits)
        paths.append(
            dict(
                path,
                address_pairs=addresses,
                verdict="unknown"
                if pair_limits
                else "reachable"
                if any(row["allowed"] for row in addresses)
                else "unreachable",
                decisions=[_merge_decisions(batch) for batch in layers.values()],
                visibility_limits=sorted(pair_limits),
            )
        )
    return {
        "allowed": _summary_ports(allowed),
        "paths": paths,
        "visibility_limits": limits,
        "evidence_refs": cited,
    }
