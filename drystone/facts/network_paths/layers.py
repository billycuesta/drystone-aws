"""Evaluate one address pair over the security group, ACL and routing decision layers."""

from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network

from . import ports, routing
from .endpoints import (
    ACLS,
    ENIS,
    GROUPS,
    NAT_GATEWAY_INTERFACE_TYPES,
    PREFIX_LISTS,
    ROUTES,
    group_ids,
    records,
    text,
)
from .prefix_lists import match_prefix_list

_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah", 58: "icmpv6"}
_ALIASES = {name: number for number, name in _NAMES.items()} | {
    "ipv6-icmp": 58,
    "icmp6": 58,
    "all": -1,
    "any": -1,
}
TRANSPORT = {6, 17}

_GROUPLESS_INTERFACE_TYPES = NAT_GATEWAY_INTERFACE_TYPES | {
    "gateway_load_balancer",
    "gateway_load_balancer_endpoint",
    "transit_gateway",
}


def protocol_number(value):
    if isinstance(value, str):
        value = value.strip().lower()
        if value in _ALIASES:
            return _ALIASES[value]
        if value == "-1" or (len(value) <= 3 and value.isascii() and value.isdecimal()):
            value = int(value)
    return value if type(value) is int and -1 <= value <= 255 else None


@dataclass(frozen=True)
class Protocols:
    numbers: tuple[int, ...]

    @property
    def representative(self):
        return self.numbers[0]

    @property
    def transport(self):
        return self.representative in TRANSPORT

    @property
    def label(self):
        if len(self.numbers) == 1:
            return _NAMES.get(self.representative, str(self.representative))
        ranges = ports.union(tuple((n, n) for n in self.numbers))
        return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)

    def display(self, candidates):
        return {"protocol": self.label, "ports": ports.render(candidates) if self.transport else []}


def protocol_sets(requested, port, family, rules):
    valid = set(range(256)) - ({58} if family == 4 else {1})
    if port is not None:
        valid &= TRANSPORT
    if requested != -1:
        return [Protocols((requested,))] if requested in valid else []
    explicit = {1, 6, 17, 58} | {protocol_number(rule.get(field)) for rule, field in rules}
    batches = [Protocols((n,)) for n in sorted(valid & explicit)]
    if remaining := valid - explicit:
        batches.append(Protocols(tuple(sorted(remaining))))
    return batches


def _cidr_matches(value, address, *, deny=False):
    network = routing.network(value)
    if network is None:
        return None
    if address.version != network.version:
        return False
    if isinstance(address, (IPv4Network, IPv6Network)):
        if address.subnet_of(network):
            return True
        if deny and address.overlaps(network):
            # A narrow earlier deny may prevent an unrestricted internet path.
            return None
        return False
    return address in network


def _rule_ports(rule, proto, candidates, *, acl=False):
    number = protocol_number(rule.get("Protocol" if acl else "IpProtocol"))
    if number is None:
        return candidates, "missing_evidence"
    if number not in (-1, proto.representative):
        return (), None
    if number == -1:
        return candidates, None
    if proto.transport:
        if acl:
            span = rule.get("PortRange", {})
            bounds = (
                ports.bounds(span.get("From"), span.get("To"))
                if isinstance(span, Mapping)
                else None
            )
        else:
            bounds = ports.bounds(rule.get("FromPort"), rule.get("ToPort"))
        return (
            (ports.intersect(bounds, candidates), None)
            if bounds
            else (candidates, "missing_evidence")
        )
    if number in (1, 58):
        if acl:
            span = rule.get("IcmpTypeCode", {})
            type_code = (span.get("Type"), span.get("Code")) if isinstance(span, Mapping) else ()
        else:
            type_code = rule.get("FromPort"), rule.get("ToPort")
        if type_code != (-1, -1):
            # Type/code-specific paths need message-specific return rules, not ephemeral ports.
            return candidates, "icmp_type_code"
    return candidates, None


@dataclass(frozen=True)
class Check:
    allowed: tuple = ()
    uncertain: tuple = ()
    rules: tuple = ()
    limits: tuple = ()
    refs: tuple = ()


def _hit(rule, action, span, proto, **detail):
    return {"rule": rule, "action": action, **proto.display(span), **detail}


def _missing(proto, candidates, reason="missing_evidence"):
    return Check(
        uncertain=candidates, rules=(_hit(reason, "unknown", candidates, proto),), limits=(reason,)
    )


def rules_for_groups(rows, eni):
    ids = group_ids(records(eni.get("Groups")))
    if rows is None or ids is None or not ids or any(not text(row.get("GroupId")) for row in rows):
        return None
    return tuple(
        sorted(
            (row for row in rows if row["GroupId"] in ids),
            key=lambda row: text(row.get("SecurityGroupRuleId")),
        )
    )


def _sg_peer(row, peer, address, peering):
    if "ReferencedGroupInfo" in row:
        if peer is None:
            return False, None
        ref = row["ReferencedGroupInfo"]
        ids = group_ids(records(peer.get("Groups")))
        if not isinstance(ref, Mapping) or not text(ref.get("GroupId")) or ids is None:
            return None, "missing_evidence"
        if ref["GroupId"] not in ids:
            return False, None
        if (ref.get("VpcPeeringConnectionId") and ref["VpcPeeringConnectionId"] != peering) or (
            ref.get("VpcId") and ref["VpcId"] != peer.get("VpcId")
        ):
            return False, None
        # The referenced owner is the group's owner, not necessarily the ENI's
        # owner (a shared group can be attached by a different account).
        return True, None
    key, other = ("CidrIpv4", "CidrIpv6") if address.version == 4 else ("CidrIpv6", "CidrIpv4")
    if key not in row and other in row:
        return False, None
    return _cidr_matches(row.get(key), address), None


def security_groups(
    evidence, region, rows, eni, peer, address, service, egress, proto, candidates, peering
):
    if rows is None:
        return _missing(proto, candidates)
    allowed, uncertain, rules, limits, refs = (), (), [], set(), set()
    for row in rows:
        direction = row.get("IsEgress")
        if type(direction) is bool and direction is not egress:
            continue
        span, limit = _rule_ports(row, proto, candidates)
        if not span:
            continue
        detail = {"group": row["GroupId"]}
        if "PrefixListId" in row:
            refs.add((PREFIX_LISTS, region))
            match = match_prefix_list(evidence, region, row["PrefixListId"], address, service)
            matches, peer_limit = (None, "prefix_list") if match.gap else (match.matches, None)
            detail.update(match.detail)
        else:
            matches, peer_limit = _sg_peer(row, peer, address, peering)
        if matches is False:
            continue
        rule = text(row.get("SecurityGroupRuleId"))
        reason = peer_limit or limit
        if matches is None or reason or not rule or type(direction) is not bool:
            uncertain = ports.union(uncertain, span)
            rule = rule or "missing_evidence"
            limits.add(reason or "missing_evidence")
            rules.append(_hit(rule, "unknown", span, proto, **detail))
        else:
            allowed = ports.union(allowed, span)
            rules.append(_hit(rule, "allow", span, proto, **detail))
    uncertain = ports.subtract(uncertain, allowed)
    if blocked := ports.subtract(candidates, ports.union(allowed, uncertain)):
        rules.append(
            _hit(
                "implicit_deny",
                "block",
                blocked,
                proto,
                groups=sorted(group_ids(records(eni["Groups"]))),
            )
        )
    return Check(allowed, uncertain, tuple(rules), tuple(sorted(limits)), tuple(sorted(refs)))


def acl_for(rows, eni):
    if rows is None:
        return None
    matches = []
    for row in rows:
        if row.get("VpcId") != eni.get("VpcId"):
            continue
        associations = records(row.get("Associations"))
        if associations is None:
            return None
        if any(assoc.get("SubnetId") == eni.get("SubnetId") for assoc in associations):
            matches.append(row)
    return matches[0] if len(matches) == 1 else None


def _acl_direction(acl, address, egress, proto, candidates):
    if (
        acl is None
        or not text(acl.get("NetworkAclId"))
        or (entries := records(acl.get("Entries"))) is None
    ):
        return _missing(proto, candidates)
    key, other = (
        ("CidrBlock", "Ipv6CidrBlock") if address.version == 4 else ("Ipv6CidrBlock", "CidrBlock")
    )
    directional = [
        row
        for row in entries
        if (type(row.get("Egress")) is not bool or row["Egress"] is egress)
        and (key in row or other not in row)
    ]
    numbers = [row.get("RuleNumber") for row in directional]
    if any(type(n) is not int for n in numbers) or len(set(numbers)) != len(numbers):
        return _missing(proto, candidates)

    remaining, allowed, uncertain, rules, limits = candidates, (), (), [], set()
    for row in sorted(directional, key=lambda rule: rule["RuleNumber"]):
        action = row.get("RuleAction")
        matches = _cidr_matches(row.get(key), address, deny=action != "allow")
        if matches is False:
            continue
        span, reason = _rule_ports(row, proto, remaining, acl=True)
        if not span:
            continue
        if (
            matches is None
            or reason
            or type(row.get("Egress")) is not bool
            or action not in ("allow", "deny")
        ):
            split = (
                matches is None
                and isinstance(address, (IPv4Network, IPv6Network))
                and (network := routing.network(row.get(key))) is not None
                and not address.subnet_of(network)
            )
            limits.add(reason or ("internet_acl_range" if split else "missing_evidence"))
            uncertain = ports.union(uncertain, span)
            decision = "unknown"
        elif action == "allow":
            allowed = ports.union(allowed, span)
            decision = "allow"
        else:
            decision = "block"
        rules.append(_hit(row["RuleNumber"], decision, span, proto, acl=acl["NetworkAclId"]))
        remaining = ports.subtract(remaining, span)
        if not remaining:
            break
    if remaining:
        rules.append(_hit("implicit_deny", "block", remaining, proto, acl=acl["NetworkAclId"]))
    return Check(allowed, uncertain, tuple(rules), tuple(sorted(limits)))


def _combine(a, b):
    allowed = ports.intersect(a.allowed, b.allowed)
    return Check(
        allowed,
        ports.subtract(
            ports.intersect(
                ports.union(a.allowed, a.uncertain), ports.union(b.allowed, b.uncertain)
            ),
            allowed,
        ),
        a.rules + b.rules,
        tuple(sorted(set(a.limits + b.limits))),
    )


def network_acl(acl, address, egress, proto, candidates):
    forward = _acl_direction(acl, address, egress, proto, candidates)
    return_candidates = ports.EPHEMERAL if proto.transport else candidates
    reverse = _acl_direction(acl, address, not egress, proto, return_candidates)
    # The same client port has to pass both reverse ACLs; intersect them end to end.
    return forward, reverse


def _route_check(route, direction, proto, candidates, region):
    detail = route.detail
    if route.refs and route.refs[0][1] != region:
        detail = {**detail, "region": route.refs[0][1]}
    return Check(
        candidates if route.action == "allow" else (),
        candidates if route.action == "unknown" else (),
        (_hit(route.rule, route.action, candidates, proto, direction=direction, **detail),),
        (route.rule,) if route.action == "unknown" else (),
    )


def _direction(check, direction):
    return Check(
        check.allowed,
        check.uncertain,
        tuple(dict(rule, direction=direction) for rule in check.rules),
        check.limits,
    )


def _decision(checks, candidates):
    combined = checks[0]
    for check in checks[1:]:
        combined = _combine(combined, check)
    decision = (
        "unknown"
        if combined.limits or combined.uncertain
        else "block"
        if not combined.allowed
        else "allow"
        if combined.allowed == candidates
        else "partial"
    )
    return {"decision": decision, "rules": list(combined.rules)}


_LAYERS = (
    "source_sg",
    "source_acl",
    "route",
    "nat_private_acl",
    "nat_public_acl",
    "destination_acl",
    "destination_sg",
)


@dataclass(frozen=True)
class Layer:
    refs: tuple
    check: object
    reverse: str = ""  # ACLs on the same side of NAT must allow a common client port.


def _sg_exempt_layer(region, eni):
    interface_type = text(eni.get("InterfaceType"))
    if interface_type not in _GROUPLESS_INTERFACE_TYPES:
        groups = records(eni.get("Groups"))
        # For an NLB, only an explicitly empty list proves no groups are attached.
        if interface_type != "network_load_balancer" or groups is None or groups:
            return None

    def check(proto, candidates):
        rule = _hit(
            "security_groups_not_applicable",
            "allow",
            candidates,
            proto,
            interface_type=interface_type,
        )
        return (Check(candidates, rules=(rule,)),)

    return Layer(((ENIS, region),), check)


def _sg_layer(evidence, region, rules, eni, peer, address, service, egress, peering):
    def check(proto, candidates):
        return (
            security_groups(
                evidence,
                region,
                rules,
                eni,
                peer,
                address,
                service,
                egress,
                proto,
                candidates,
                peering,
            ),
        )

    return Layer(((GROUPS, region),), check)


def _acl_layer(region, acl, address, egress, reverse="client"):
    def check(proto, candidates):
        forward, reply = network_acl(acl, address, egress, proto, candidates)
        return _direction(forward, "forward"), _direction(reply, "return")

    return Layer(((ACLS, region),), check, reverse)


def _direct_layer(region):
    def check(proto, candidates):
        return (Check(candidates, rules=(_hit("same_subnet", "allow", candidates, proto),)),)

    return Layer(((ENIS, region),), check)


def _route_layer(region, hops):
    refs = (
        (ROUTES, region),
        *sorted({ref for _, hop in hops for ref in hop.refs} - {(ROUTES, region)}),
    )

    def check(proto, candidates):
        return tuple(
            _route_check(hop, direction, proto, candidates, region) for direction, hop in hops
        )

    return Layer(refs, check)


def _acl_decision(checks, proto, candidates, disjoint):
    forward, reverse = checks
    if disjoint:
        reason = _hit("no_common_return_port", "block", candidates, proto, direction="return")
        return _decision((forward, Check(rules=(*reverse.rules, reason))), candidates)
    mapped = Check(
        candidates if reverse.allowed else (),
        candidates if reverse.uncertain and not reverse.allowed else (),
        reverse.rules,
        reverse.limits,
    )
    return _decision((forward, mapped), candidates)


def _calculate(layers, requested, port, family, rules):
    collected = {name: [] for name in _LAYERS if name in layers}
    extra_refs = {name: set() for name in layers}
    limits, allowed = set(), []
    for proto in protocol_sets(requested, port, family, rules):
        candidates = (
            (((port, port),) if port is not None else ports.ALL)
            if proto.transport
            else ports.PORTLESS
        )
        forward, replies = candidates, {}
        for name, layer in layers.items():
            checks = layer.check(proto, candidates)
            for check in checks:
                limits.update(check.limits)
                extra_refs[name].update(check.refs)
            if layer.reverse:
                outbound, reply = checks
                replies.setdefault(layer.reverse, {})[name] = checks
                checks = (outbound,)
            else:
                collected[name].append(_decision(checks, candidates))
            for check in checks:
                forward = ports.intersect(forward, check.allowed)
        for acls in replies.values():
            reverse_checks = [reply for _, reply in acls.values()]
            combined = reverse_checks[0]
            for reply in reverse_checks[1:]:
                combined = _combine(combined, reply)
            disjoint = not (combined.allowed or combined.uncertain) and all(
                reply.allowed for reply in reverse_checks
            )
            if not combined.allowed:
                forward = ()
            for name, checks in acls.items():
                collected[name].append(_acl_decision(checks, proto, candidates, disjoint))
        if forward:
            allowed.append((proto, forward))

    decisions = []
    for name, batches in collected.items():
        refs = (*layers[name].refs, *sorted(extra_refs[name] - set(layers[name].refs)))
        key, region = refs[0]
        states = {row["decision"] for row in batches}
        decisions.append(
            {
                "layer": name,
                "decision": "unknown"
                if "unknown" in states
                else next(iter(states))
                if len(states) == 1
                else "partial",
                "evidence_key": key,
                "also_evidence": sorted({extra for extra, _ in refs if extra != key}),
                "evidence_refs": [{"key": k, "region": r} for k, r in refs],
                "rules": [rule for row in batches for rule in row["rules"]],
            }
        )
    return allowed, decisions, limits


def evaluate_address_pair(
    evidence,
    src_region,
    dst_region,
    source,
    destination,
    src_ip,
    dst_ip,
    requested,
    port,
    *,
    src_service=None,
    dst_service=None,
    internet_route=routing.internet,
):
    """Evaluate one address pair, using a /0 network to represent either internet end."""
    same_subnet = (
        source is not None
        and destination is not None
        and src_region == dst_region
        and source["VpcId"] == destination["VpcId"]
        and source["SubnetId"] == destination["SubnetId"]
    )
    hops, layers, rules, peering = (), {}, [], None
    visible = str(src_ip), str(dst_ip)
    if same_subnet:
        layers.update(
            {name: _direct_layer(src_region) for name in ("route", "source_acl", "destination_acl")}
        )
    elif source is None or destination is None:
        ingress = source is None
        region, eni, local_ip, remote = (
            (dst_region, destination, dst_ip, src_ip)
            if ingress
            else (src_region, source, src_ip, dst_ip)
        )
        service = src_service if ingress else dst_service
        if service:
            hops = routing.service_range(evidence, region, eni, remote, service, ingress=ingress)
            visible = (service, str(local_ip)) if ingress else (str(local_ip), service)
            nat = None
        else:
            hops, nat, public = internet_route(
                evidence, region, eni, local_ip, remote, ingress=ingress
            )
            visible = (str(remote), str(public)) if ingress else (str(public), str(remote))
        layers["route"] = _route_layer(region, hops)
        if nat is not None:
            acl = acl_for(evidence.rows(ACLS, region), nat)
            layers["nat_private_acl"] = _acl_layer(region, acl, local_ip, False)
            layers["nat_public_acl"] = _acl_layer(region, acl, remote, True, reverse="translated")
            if acl:
                rules.extend((row, "Protocol") for row in records(acl.get("Entries")) or ())
    else:
        hops = routing.between(
            evidence, src_region, dst_region, source, destination, src_ip, dst_ip
        )
        layers["route"] = _route_layer(src_region, hops)
        if src_region == dst_region and all(hop.rule == "peering" for _, hop in hops):
            peering = hops[0][1].detail["target"]

    for side, region, eni, peer, address, service, egress in (
        ("source", src_region, source, destination, dst_ip, dst_service, True),
        ("destination", dst_region, destination, source, src_ip, src_service, False),
    ):
        if eni is None:
            continue
        sg_layer = _sg_exempt_layer(region, eni)
        if sg_layer is None:
            group_rules = rules_for_groups(evidence.rows(GROUPS, region), eni)
            if peer is not None and not (
                peering or source["VpcId"] == destination["VpcId"] and src_region == dst_region
            ):
                # Group references do not authorize paths over unverified or inter-region peering.
                peer = None
            sg_layer = _sg_layer(
                evidence, region, group_rules, eni, peer, address, service, egress, peering
            )
            rules.extend((row, "IpProtocol") for row in group_rules or ())
        layers[f"{side}_sg"] = sg_layer
        if not same_subnet:
            acl = acl_for(evidence.rows(ACLS, region), eni)
            layers[f"{side}_acl"] = _acl_layer(region, acl, address, egress)
            if acl:
                rules.extend((row, "Protocol") for row in records(acl.get("Entries")) or ())

    allowed, decisions, limits = _calculate(layers, requested, port, src_ip.version, rules)
    if any(
        hop.action == "block"
        and hop.rule
        in {
            "blackhole",
            "filtered",
            "deleted_route_target",
            "no_public_address",
            "egress_only_ingress",
        }
        for _, hop in hops
    ):
        # These are definitive route/address blockers, even if a separate layer is unreadable.
        limits.clear()
    return allowed, decisions, limits, visible
