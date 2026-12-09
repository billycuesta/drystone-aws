"""Propose candidate resources and audit internal paths to the auditor's selections."""

import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from itertools import product

from drystone.core.evidence import CollectionStatus
from drystone.facts.network_paths import evaluate_interface_pairs
from drystone.facts.network_paths.endpoints import (
    ACLS,
    ENIS,
    EVIDENCE_KEYS,
    GROUPS,
    NAT_GATEWAY_INTERFACE_TYPES,
    PEERS,
    ROUTES,
    Evidence,
    arn_parts,
    endpoint_catalog,
    records,
    select_endpoints,
    text,
)

FACT = "drystone.facts.segmentation_sensitive:effective_segmentation"
INVENTORY_TYPES = {
    "inventory/rds_instances": ("rds_instance", "rds", "DBInstanceIdentifier"),
    "inventory/rds_clusters": ("rds_cluster", "rds", "DBClusterIdentifier"),
    "inventory/efs_file_systems": ("efs", "elasticfilesystem", "FileSystemId"),
    "inventory/lambda_functions": ("lambda", "lambda", "FunctionName"),
}
SOURCE_KEYS = tuple(sorted(EVIDENCE_KEYS | INVENTORY_TYPES.keys()))
_SERVICE_TYPES = {
    "rds": "rds",
    "elasticache": "elasticache",
    "redshift": "redshift",
    "redshift-serverless": "redshift",
    "es": "opensearch",
    "elasticsearch": "opensearch",
    "opensearch": "opensearch",
    "elasticfilesystem": "efs",
    "efs": "efs",
    "fsx": "fsx",
    "lambda": "lambda",
}


def _row(kind, region, vpc, refs, **values):
    return {
        "kind": kind,
        "region": region,
        "vpc": vpc,
        "evidence_keys": tuple(sorted(refs)),
        "values": values,
    }


def _identity(endpoint):
    return endpoint.region, endpoint.service, endpoint.identifier, endpoint.owner


def _direct(endpoint):
    return endpoint.service == "ec2" and endpoint.identifier in endpoint.interfaces


def _scope(endpoint, region, vpc):
    return (region is None or endpoint.region == region) and (
        vpc is None or any(eni.get("VpcId") == vpc for eni, _ in endpoint.interfaces.values())
    )


def _inventory(view):
    result = defaultdict(list)
    for (key, region), (entry, _) in sorted(view.items()):
        if key not in INVENTORY_TYPES or entry.status is not CollectionStatus.collected:
            continue
        label, service, member = INVENTORY_TYPES[key]
        if isinstance(entry.data, Mapping):
            for row in records(entry.data.get("resources")) or ():
                if identifier := text(row.get(member)):
                    result[region, service, identifier].append((label, key))
    return result


def _requester_type(requester):
    if parts := arn_parts(requester):
        return _SERVICE_TYPES.get(parts[0])
    name = requester.lower().removeprefix("amazon-").removesuffix(".amazonaws.com")
    return _SERVICE_TYPES.get(name)


def _candidates(catalog, attributed, inventory, region, vpc):
    for ep in catalog:
        if not _direct(ep) or not _scope(ep, region, vpc):
            continue
        eni_id = ep.identifier
        eni, _ = ep.interfaces[eni_id]
        kind = text(eni.get("InterfaceType"))
        requester = text(eni.get("RequesterId"))
        owners = attributed.get((ep.region, eni_id)) or (ep,)
        for owner in owners:
            category = (
                _SERVICE_TYPES.get(owner.service)
                or _requester_type(requester)
                or _SERVICE_TYPES.get(kind)
            )
            if not category:
                continue
            refs = ep.evidence | owner.evidence
            inventory_id = owner.identifier
            if owner.service == "elasticfilesystem":
                # Match only the structured EFS description recognized by T12; do not
                # invent a relationship from names, IP addresses, or shared groups.
                match = re.fullmatch(
                    r"EFS mount target for (fs-[\w-]+) \((fsmt-[\w-]+)\)",
                    text(eni.get("Description")),
                )
                if match and match[2] == owner.identifier:
                    inventory_id = match[1]
            matches = inventory.get((ep.region, owner.service, inventory_id), ())
            if len(matches) == 1:
                category, key = matches[0]
                refs.add((key, ep.region))
            yield _row(
                "sensitive_candidate",
                ep.region,
                text(eni.get("VpcId")),
                refs,
                resource=owner.identifier,
                interface=eni_id,
                interface_type=kind,
                requester=requester,
                category=category,
            )


def _peers(evidence, account_id):
    neighbors = defaultdict(lambda: defaultdict(set))
    for key, region in sorted(evidence.entries):
        if key != PEERS:
            continue
        for row in evidence.rows(PEERS, region) or ():
            status = row.get("Status")
            if not isinstance(status, Mapping) or status.get("Code") != "active":
                continue
            sides = [row.get(name) for name in ("RequesterVpcInfo", "AccepterVpcInfo")]
            if not all(isinstance(side, Mapping) and text(side.get("VpcId")) for side in sides):
                continue
            owners = [text(side.get("OwnerId")) for side in sides]
            if not owners[0] or owners[0] != owners[1] or account_id not in (None, owners[0]):
                continue
            a, b = [(text(side.get("Region")) or region, side["VpcId"]) for side in sides]
            if a != b:
                neighbors[a][b].add((key, region))
                neighbors[b][a].add((key, region))
    return neighbors


def _attributed_interfaces(catalog):
    attributed = defaultdict(list)
    for ep in catalog:
        if not _direct(ep):
            for eni in ep.interfaces:
                attributed[ep.region, eni].append(ep)
    return attributed


def _source_index(catalog, attributed):
    by_vpc = defaultdict(list)
    for ep in catalog:
        if _direct(ep):
            eni, _ = ep.interfaces[ep.identifier]
            if (vpc := text(eni.get("VpcId"))) and eni.get(
                "InterfaceType"
            ) not in NAT_GATEWAY_INTERFACE_TYPES:
                owners = attributed.get((ep.region, ep.identifier)) or (ep,)
                by_vpc[ep.region, vpc].extend((owner, ep.identifier, eni) for owner in owners)
    return by_vpc


def _path_observations(result, row, refs, values):
    for path in result["paths"]:
        pair = dict(values, source_eni=path["source"], destination_eni=path["destination"])
        if path["verdict"] == "unknown":
            yield row("sensitive_unknown", refs, **pair, limits=path["visibility_limits"])
        if path["verdict"] != "unreachable":
            continue
        if reason := path.get("reason"):
            yield row(
                "sensitive_block",
                refs,
                **pair,
                layer="destination_interface",
                rule=reason,
                objects=(),
                direction="",
            )
        for decision in path["decisions"]:
            block_refs = {(ref["key"], ref["region"]) for ref in decision["evidence_refs"]}
            # A single blocking rule can appear for many protocols and address pairs.
            blocks = set()
            for rule in decision["rules"]:
                if rule["action"] == "block":
                    objects = tuple(
                        value
                        for field in ("acl", "table", "target")
                        if (value := text(rule.get(field)))
                    ) + tuple(rule.get("groups", ()))
                    blocks.add((str(rule["rule"]), objects, text(rule.get("direction"))))
            for rule, objects, direction in sorted(blocks):
                yield row(
                    "sensitive_block",
                    refs | block_refs,
                    **pair,
                    layer=decision["layer"],
                    rule=rule,
                    objects=objects,
                    direction=direction,
                )


def _endpoint_name(endpoint):
    return endpoint.arn or endpoint.identifier


def _calculate(evidence, destination, vpc_filter, index, neighbors, attributed):
    own = set(destination.interfaces)
    if _direct(destination):
        # An ENI selector limits the destination to that ENI. When its owning
        # resource is known, other ENIs of that same resource are not sources.
        owners = attributed.get((destination.region, destination.identifier), ())
        if len(owners) == 1:
            own.update(owners[0].interfaces)
    targets = defaultdict(list)
    for eni, (row, _) in sorted(destination.interfaces.items()):
        vpc = text(row.get("VpcId"))
        if vpc_filter in (None, vpc):
            targets[vpc].append((eni, row))
    if not targets:
        reason = "no_vpc" if destination.no_vpc else "missing_interface"
        yield _row(
            "sensitive_unavailable",
            destination.region,
            "",
            destination.evidence,
            selector=_endpoint_name(destination),
            reason=reason,
        )
    for vpc, interfaces in sorted(targets.items()):
        if vpc:
            yield from _calculate_vpc(evidence, destination, vpc, interfaces, own, index, neighbors)
        else:
            yield _row(
                "sensitive_unavailable",
                destination.region,
                vpc,
                destination.evidence,
                selector=_endpoint_name(destination),
                reason="missing_evidence",
            )


def _calculate_vpc(evidence, destination, vpc, interfaces, own, index, neighbors):
    dst_scope = (destination.region, vpc)
    target = _endpoint_name(destination)

    def row(kind, refs, **values):
        return _row(kind, *dst_scope, refs, destination=target, **values)

    refs = destination.evidence | {(PEERS, destination.region)}
    yield row("sensitive_target", refs)
    by_source = defaultdict(list)
    for peer, peer_refs in sorted({dst_scope: set(), **neighbors[dst_scope]}.items()):
        if peer != dst_scope and evidence.rows(ENIS, peer[0]) is None:
            yield row(
                "sensitive_peer_unknown",
                refs | peer_refs | {(ENIS, peer[0])},
                peer_region=peer[0],
                peer_vpc=peer[1],
            )
        for source, source_eni, data in index[peer]:
            if source.region != destination.region or source_eni not in own:
                by_source[_identity(source)].append((source, source_eni, data, peer_refs))
    for _, eligible in sorted(by_source.items()):
        source = eligible[0][0]
        pair_refs = refs | source.evidence | set().union(*(item[3] for item in eligible))
        source_interfaces = [
            (eni, data) for _, eni, data, _ in sorted(eligible, key=lambda x: x[1])
        ]
        result = evaluate_interface_pairs(
            evidence, source, destination, product(source_interfaces, interfaces)
        )
        verdict = (
            "unknown"
            if result["visibility_limits"]
            else "reachable"
            if result["allowed"]
            else "unreachable"
        )
        values = {"source": _endpoint_name(source), "source_region": source.region}
        attribution = sorted({source.interfaces[eni][1] for eni, _ in source_interfaces})
        yield row(
            "sensitive_group",
            pair_refs | result["evidence_refs"],
            **values,
            verdict=verdict,
            attribution=("unattributed",) if _direct(source) else attribution,
            allowed=result["allowed"],
            pairs=len(result["paths"]),
        )
        yield from _path_observations(result, row, pair_refs, values)


def effective_segmentation(
    view, *, regions=None, region_filter=None, vpc_filter=None, account_id=None, resources=None
):
    scope = (
        set(regions)
        if regions is not None
        else {region for _, region in view if region != "global"}
    )
    target_scope = scope if region_filter is None else scope & {region_filter}
    # A target filter does not hide eligible sources in another confirmed region.
    view = {ref: source for ref, source in view.items() if ref[1] in (scope | {"global"})}
    evidence = Evidence(entry for entry, _ in view.values())
    catalog = endpoint_catalog(evidence)
    attributed = _attributed_interfaces(catalog)
    selectors = sorted({value.strip() for value in (resources or ())})
    if not selectors:
        rows = list(_candidates(catalog, attributed, _inventory(view), region_filter, vpc_filter))
    else:
        rows, resolved = [], {}
        for selector in selectors:
            options = [ep for ep in select_endpoints(catalog, selector) if ep.service != "internet"]
            matches = [ep for ep in options if _scope(ep, region_filter, vpc_filter)]
            if not options:
                rows.append(
                    _row(
                        "sensitive_unresolved",
                        region_filter or "",
                        vpc_filter or "",
                        {(ENIS, r) for r in target_scope},
                        selector=selector,
                    )
                )
            elif len(options) > 1:
                for ep in matches:
                    for eni, (data, _) in sorted(ep.interfaces.items()) or [("", ({}, ""))]:
                        vpc = text(data.get("VpcId"))
                        if vpc_filter is None or vpc == vpc_filter:
                            rows.append(
                                _row(
                                    "sensitive_ambiguous",
                                    ep.region,
                                    vpc,
                                    ep.evidence,
                                    selector=selector,
                                    resource=_endpoint_name(ep),
                                    service=ep.service,
                                    interface=eni,
                                )
                            )
            elif matches:
                resolved[_identity(matches[0])] = matches[0]
        index = _source_index(catalog, attributed)
        neighbors = _peers(evidence, account_id)
        for ep in resolved.values():
            rows.extend(_calculate(evidence, ep, vpc_filter, index, neighbors, attributed))
    keys = (ENIS, PEERS, GROUPS, ACLS, ROUTES) if selectors else (ENIS,)
    coverage = [
        _row(
            "coverage",
            region,
            "",
            {(key, region) for key in keys},
            unknown=tuple(key for key in keys if evidence.rows(key, region) is None),
        )
        for region in sorted(scope if selectors else target_scope)
    ]
    return {
        "counts": dict(Counter(row["kind"] for row in rows)),
        "rows": rows,
        "coverage": coverage,
        "not_applicable": None,
    }
