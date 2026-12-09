"""Compare saved, ordered network ACLs with unrestricted traffic per IP family."""

from collections.abc import Mapping
from dataclasses import dataclass

from drystone.facts.network_paths.endpoints import records
from drystone.facts.network_paths.routing import network


@dataclass(frozen=True)
class Rule:
    number: int
    egress: bool
    version: int
    allow: bool
    box: tuple[tuple[int, int], ...]


def _interval(lo, hi, maximum):
    if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi <= maximum:
        raise ValueError
    return lo, hi


def parse_acl_rule(row):
    number, egress, action = (row.get(key) for key in ("RuleNumber", "Egress", "RuleAction"))
    cidrs = [key for key in ("CidrBlock", "Ipv6CidrBlock") if key in row]
    if (
        type(number) is not int
        or type(egress) is not bool
        or action not in ("allow", "deny")
        or len(cidrs) != 1
    ):
        raise ValueError
    cidr = network(row[cidrs[0]])
    if cidr is None or cidr.version != (4 if cidrs[0] == "CidrBlock" else 6):
        raise ValueError
    raw = row.get("Protocol")
    if type(raw) not in (int, str):
        raise ValueError
    protocol = int(raw)
    protocols = (0, 255) if protocol == -1 else _interval(protocol, protocol, 255)
    first, second = (0, 65535), (0, 255)
    if protocol in (6, 17):
        span = row.get("PortRange", {})
        if not isinstance(span, Mapping):
            raise ValueError
        first = _interval(span.get("From"), span.get("To"), 65535)
    elif protocol == (1 if cidr.version == 4 else 58):
        span = row.get("IcmpTypeCode", {})
        if not isinstance(span, Mapping):
            raise ValueError
        kind, code = span.get("Type", -1), span.get("Code", -1)
        first = (0, 255) if kind == -1 else _interval(kind, kind, 255)
        second = (0, 255) if code == -1 else _interval(code, code, 255)
    return Rule(
        number,
        egress,
        cidr.version,
        action == "allow",
        (
            (int(cidr.network_address), int(cidr.broadcast_address)),
            protocols,
            first,
            second,
        ),
    )


def _intersection(left, right):
    ranges = tuple((max(a, c), min(b, d)) for (a, b), (c, d) in zip(left, right, strict=True))
    return ranges if all(a <= b for a, b in ranges) else None


def _subtract(box, inside):
    """Split box minus its intersection into disjoint slices."""
    middle = list(box)
    for i, ((lo, hi), (a, b)) in enumerate(zip(box, inside, strict=True)):
        if lo < a:
            middle[i] = lo, a - 1
            yield tuple(middle)
        if b < hi:
            middle[i] = b + 1, hi
            yield tuple(middle)
        middle[i] = a, b


def _direction(rules, version):
    universe = ((0, 2 ** (32 if version == 4 else 128) - 1), (0, 255), (0, 65535), (0, 255))
    # ICMP has type and code, TCP/UDP have a port, and other protocols have neither.
    # Model only real values so, for example, permitting every ICMP type is complete.
    remaining, start = [], 0
    for proto, first, second in sorted(
        ((1 if version == 4 else 58, 255, 255), (6, 65535, 0), (17, 65535, 0))
    ):
        if start < proto:
            remaining.append((universe[0], (start, proto - 1), (0, 0), (0, 0)))
        remaining.append((universe[0], (proto, proto), (0, first), (0, second)))
        start = proto + 1
    remaining.append((universe[0], (start, 255), (0, 0), (0, 0)))
    blocked, earlier = [], []
    shadowed = []
    for rule in rules:
        # AWS's final '*' deny represents implicit fall-through, not an auditor-authored rule.
        if not rule.allow and rule.number < 32767:
            for allow in earlier:
                if _intersection(rule.box, allow.box) == rule.box and not any(
                    _intersection(rule.box, box) for box in blocked
                ):
                    shadowed.append(
                        {
                            "deny": rule.number,
                            "allow": allow.number,
                            "allow_all": allow.box == universe,
                            "direction": "outbound" if rule.egress else "inbound",
                            "version": version,
                        }
                    )
                    break
        next_remaining = []
        for box in remaining:
            overlap = _intersection(box, rule.box)
            if overlap is None:
                next_remaining.append(box)
                continue
            if not rule.allow:
                blocked.append(overlap)
            next_remaining.extend(_subtract(box, overlap))
        remaining = next_remaining
        if rule.allow:
            earlier.append(rule)
        if len(remaining) + len(blocked) > 4096:
            return None, shadowed  # Avoid exponential work on malformed or unusually large ACLs.
    return bool(remaining or blocked), shadowed


def inspect_acl(acl):
    """Report first-match restrictions and explicit denies covered by earlier allows."""
    entries = records(acl.get("Entries"))
    if entries is None:
        return {}, []
    grouped = {}
    invalid = set()
    for row in entries:
        try:
            rule = parse_acl_rule(row)
        except ValueError:
            # Unreadable rules may sort before a seemingly definitive result.
            return {}, []
        group = (rule.version, rule.egress)
        by_number = grouped.setdefault(group, {})
        if rule.number in by_number:
            invalid.add(group)
        by_number[rule.number] = rule
    restrictions, shadowed = {}, []
    for version in (4, 6):
        for egress in (False, True):
            group = version, egress
            if group in invalid:
                continue
            ordered = grouped.get(group, {})
            restricted, denies = _direction([ordered[num] for num in sorted(ordered)], version)
            restrictions[group] = restricted
            shadowed.extend(denies)
    return restrictions, shadowed
