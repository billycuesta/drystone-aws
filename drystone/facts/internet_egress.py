"""Join T12 internet paths with phase 3 observations for initiating interfaces."""

from collections import Counter, defaultdict

from drystone.facts import segmentation
from drystone.facts.network_paths import evaluate_interface_pairs
from drystone.facts.network_paths.endpoints import (
    ACLS,
    ENIS,
    GROUPS,
    NAT_GATEWAY_INTERFACE_TYPES,
    VPC_ENDPOINTS,
    Endpoint,
    Evidence,
    endpoint_catalog,
    group_ids,
    records,
    text,
)
from drystone.facts.segmentation_services import observation, private_endpoints

FACT = "drystone.facts.internet_egress:internet_egress"
SOURCE_KEYS = tuple(
    dict.fromkeys((*segmentation.SG_RULE_KEYS, *segmentation.TIER_KEYS, ACLS, VPC_ENDPOINTS))
)
_WAYS = {"internet_gateway", "egress_only_gateway", "nat_gateway"}


def _allowed(result):
    return tuple((row["protocol"], tuple(map(tuple, row["ports"]))) for row in result)


def _gateway_paths(path):
    pairs = path.get("address_pairs", ())
    route = next((row for row in path["decisions"] if row["layer"] == "route"), None)
    if route is None:
        return ()
    # Match the engine's forward gateway chain to that address pair's allowed ports.
    # The chain may exist even when some later layer blocks the path.
    paths = []
    for pair in pairs:
        seen = set()
        for rule in route["rules"]:
            if (
                rule["rule"] in _WAYS
                and rule["action"] == "allow"
                and rule.get("addresses", pair["addresses"]) == pair["addresses"]
            ):
                gateway = (rule["rule"], rule["target"])
                if gateway not in seen:
                    seen.add(gateway)
                    paths.append(
                        dict(
                            way=gateway[0],
                            target=gateway[1],
                            peer=pair["addresses"][1],
                            allowed=_allowed(pair["allowed"]),
                        )
                    )
    return tuple(paths)


def _regional_rows(view, evidence, region, sources):
    subnets = {
        row["values"]["subnet"]: row for row in segmentation.subnet_observations(evidence, region)
    }
    associations = {
        row["values"]["subnet"]: row
        for row in segmentation.internal_routes(view, evidence, region)
        if row["kind"] == "subnet_table"
    }
    groups = {
        row["values"]["group"]: row
        for row in segmentation.security_group_egress(view, evidence, region)
        if row["kind"] == "security_group_egress"
    }
    endpoints = defaultdict(list)
    for row in private_endpoints(view, evidence, region):
        if row["kind"] == "private_endpoint":
            endpoints[row["vpc"]].append(row)
    known_endpoints = evidence.rows(VPC_ENDPOINTS, region) is not None
    internet = Endpoint("", "internet", "internet")
    results = {}
    for source, identifier, interface in sources:
        refs = set(source.evidence)
        if identifier not in results:
            results[identifier] = evaluate_interface_pairs(
                evidence, source, internet, (((identifier, interface), ("internet", None)),)
            )
        result = results[identifier]
        refs.update(result["evidence_refs"])
        verdict = (
            "unknown"
            if result["visibility_limits"]
            else "reachable"
            if result["allowed"]
            else "unreachable"
        )
        vpc, subnet = text(interface.get("VpcId")), text(interface.get("SubnetId"))
        route_data = dict(tier="unknown", table="", association=None)
        for lookup, fields in ((subnets, ("tier",)), (associations, ("table", "association"))):
            if subnet in lookup and lookup[subnet]["vpc"] == vpc:
                route_data.update((field, lookup[subnet]["values"][field]) for field in fields)
                refs.update(lookup[subnet]["evidence_keys"])
        attached = group_ids(records(interface.get("Groups")))
        classifications = []
        for group in sorted(attached or ()):
            row = groups.get(group)
            classifications.append((group, row["values"]["classification"] if row else "unknown"))
            if row:
                refs.update(row["evidence_keys"])
        refs.add((VPC_ENDPOINTS, region))
        for row in endpoints[vpc]:
            refs.update(row["evidence_keys"])
        yield observation(
            "internet_egress",
            region,
            vpc,
            refs,
            resource=source.arn or source.identifier,
            interface=identifier,
            subnet=subnet,
            **route_data,
            verdict=verdict,
            allowed=_allowed(result["allowed"]),
            paths=_gateway_paths(result["paths"][0]),
            groups=tuple(classifications) if attached is not None else None,
            endpoints=tuple(row["values"] for row in endpoints[vpc])
            if known_endpoints and vpc
            else None,
        )


def internet_egress(view, *, regions=None, region_filter=None):
    scope = (
        set(regions)
        if regions is not None
        else {region for _, region in view if region != "global"}
    )
    if region_filter is not None:
        scope &= {region_filter}
    evidence = Evidence(
        entry
        for (key, region), (entry, _) in view.items()
        if key in SOURCE_KEYS and region in scope
    )
    direct, attributed = {}, defaultdict(list)
    valid_interfaces = {}
    for region in scope:
        identifiers = [
            text(row.get("NetworkInterfaceId")) for row in evidence.rows(ENIS, region) or ()
        ]
        valid_interfaces[region] = bool(
            evidence.rows(ENIS, region) is not None
            and "" not in identifiers
            and len(set(identifiers)) == len(identifiers)
        )
    for source in endpoint_catalog(evidence):
        if not valid_interfaces.get(source.region) or source.no_vpc:
            continue
        for identifier, (interface, _) in sorted(source.interfaces.items()):
            if interface.get("InterfaceType") in NAT_GATEWAY_INTERFACE_TYPES:
                continue
            key = (source.region, identifier)
            if source.service == "ec2" and source.identifier == identifier:
                direct[key] = (source, identifier, interface)
            else:
                attributed[key].append((source, identifier, interface))
    sources_by_region = defaultdict(list)
    for key in sorted(direct):
        sources_by_region[key[0]].extend(attributed[key] or [direct[key]])
    rows, coverage = [], []
    for region in sorted(scope):
        rows.extend(_regional_rows(view, evidence, region, sources_by_region[region]))
        unknown = tuple(
            key
            for key in (ENIS, GROUPS, ACLS, VPC_ENDPOINTS, *segmentation.TIER_KEYS)
            if (not valid_interfaces[region] if key == ENIS else evidence.rows(key, region) is None)
        )
        if unknown:
            coverage.append(
                observation(
                    "coverage", region, "", ((key, region) for key in unknown), unknown=unknown
                )
            )
    rank = {"reachable": 0, "unknown": 1, "unreachable": 2}
    rows.sort(
        key=lambda row: (
            rank[row["values"]["verdict"]],
            row["region"],
            row["values"]["resource"],
            row["values"]["interface"],
        )
    )
    counts = Counter(row["values"]["verdict"] for row in rows)
    counts["resources"] = len({(row["region"], row["values"]["resource"]) for row in rows})
    return dict(rows=rows, counts=dict(counts), coverage=coverage)
