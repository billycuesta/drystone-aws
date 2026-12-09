"""Infer VPC environments and flag configured production/non-production links."""

import re
from collections import Counter, defaultdict
from itertools import product

from drystone.facts.network_paths.endpoints import PEERS, records, text
from drystone.facts.segmentation_connections import TGW_ATTACHMENTS, TGW_VPCS, external_connections
from drystone.facts.segmentation_services import VPCS, observation, source_rows

FACT = "drystone.facts.segmentation_environments:environment_separation"
SOURCE_KEYS = (VPCS, PEERS, TGW_ATTACHMENTS, TGW_VPCS)
ALIASES = {
    alias: environment
    for environment, aliases in (
        ("production", ("prod", "production", "pro", "prd")),
        ("development", ("dev", "development")),
        ("test", ("test", "qa", "uat", "staging", "stg", "pre", "preprod")),
    )
    for alias in aliases
}


def _inference(vpc):
    hints = [("Name", text(vpc.get("Name")))]
    hints.extend(
        (text(tag.get("Key")), text(tag.get("Value"))) for tag in records(vpc.get("Tags")) or ()
    )
    by_priority = defaultdict(set)
    examined = []
    for key, value in hints:
        if not key or not value.strip():
            continue
        field = key.casefold()
        tokens = (
            re.findall(r"[a-z0-9]+", value.casefold())
            if field == "name"
            else [value.strip().casefold()]
        )
        priority = 0 if field in {"env", "environment", "stage"} else 1 if field == "name" else 2
        hint = f"{key}={value}"
        examined.append((priority, hint))
        for token in tokens:
            if token in ALIASES:
                by_priority[priority].add((ALIASES[token], hint))
    if by_priority:
        matches = sorted(by_priority[min(by_priority)])
        if matches[0][0] == matches[-1][0]:
            return matches[0]
        return "unclassified", ", ".join(sorted({hint for _, hint in matches}))
    return "unclassified", min(examined, default=(0, ""))[1]


def _pairs(view, scope, classified, account_id):
    # Reuse 3.8's normalized peering sides and VPC attachment projection, not
    # its display strings or a second set of joins over the AWS response shapes.
    links = external_connections(
        {ref: source for ref, source in view.items() if ref[0] in SOURCE_KEYS},
        regions=scope,
        account_id=account_id,
    )["rows"]
    by_id = defaultdict(list)
    for region, vpc in classified:
        by_id[vpc].append((region, vpc))

    def location(vpc, region, account):
        if account_id and account and account != account_id:
            return None
        if region:
            return (region, vpc) if (region, vpc) in classified else None
        matches = by_id[vpc]
        return matches[0] if len(matches) == 1 else None

    active_peers = set()
    peer_sides = defaultdict(dict)
    gateways = defaultdict(lambda: defaultdict(set))
    for row in links:
        kind, region, values = row["kind"], row["region"], row["values"]
        identity = region, values["entity"]
        if kind == "peer" and values["state"] == "active":
            active_peers.add(identity)
        elif kind == "peer_side":
            if side := location(values["network"], values["location"], values["account"]):
                peer_sides[identity][values["role"]] = (side, row["evidence_keys"])
        elif (
            kind == "transit_attachment"
            and values["state"] == "available"
            and values["resource_type"] == "vpc"
            and values["gateway"]
        ):
            if side := location(values["resource"], region, values["account"]):
                gateways[region, values["gateway"]][side].update(row["evidence_keys"])
    for identity in sorted(active_peers):
        sides = peer_sides[identity]
        if {"requester", "accepter"} <= sides.keys():
            requester, left = sides["requester"]
            accepter, right = sides["accepter"]
            yield identity[1], "peering", requester, accepter, set(left) | set(right)
    for (_, gateway), sides in sorted(gateways.items()):
        prod = sorted(side for side in sides if classified[side][0] == "production")
        non_prod = sorted(side for side in sides if classified[side][0] in ("development", "test"))
        for left, right in product(prod, non_prod):
            yield gateway, "shared_transit_gateway", left, right, sides[left] | sides[right]


def environment_separation(view, *, regions, region_filter, vpc_filter, account_id):
    scope = sorted(
        set(regions)
        if regions is not None
        else {region for _, region in view if region != "global"}
    )
    selected = [region for region in scope if region_filter is None or region == region_filter]
    classified = {
        (region, vpc["VpcId"]): _inference(vpc)
        for region in scope
        for vpc in source_rows(view, VPCS, region) or ()
        if text(vpc.get("VpcId"))
    }

    def matches(side):
        region, vpc = side
        return region in selected and (vpc_filter is None or vpc_filter == vpc)

    rows = [
        observation(
            "vpc_environment", region, vpc, ((VPCS, region),), environment=environment, hint=hint
        )
        for (region, vpc), (environment, hint) in sorted(classified.items())
        if matches((region, vpc))
    ]
    flags = defaultdict(set)
    for entity, method, left, right, refs in _pairs(view, scope, classified, account_id):
        if classified[right][0] == "production":
            left, right = right, left
        if classified[left][0] == "production" and classified[right][0] in ("development", "test"):
            if matches(left) or matches(right):
                flags[entity, method, left, right].update(refs)
    for (entity, method, prod, other), refs in sorted(flags.items()):
        region, vpc = prod if matches(prod) else other
        rows.append(
            observation(
                "environment_connection",
                region,
                vpc,
                refs | {(VPCS, prod[0]), (VPCS, other[0])},
                entity=entity,
                method=method,
                prod_region=prod[0],
                prod_vpc=prod[1],
                other_region=other[0],
                other_vpc=other[1],
                environment=classified[other][0],
            )
        )
    coverage = [
        observation(
            "coverage",
            region,
            "",
            ((key, region) for key in SOURCE_KEYS),
            unknown=tuple(key for key in SOURCE_KEYS if source_rows(view, key, region) is None),
        )
        for region in selected
    ]
    return {
        "counts": dict(Counter(row["kind"] for row in rows)),
        "rows": rows,
        "coverage": coverage,
        "not_applicable": None,
    }
