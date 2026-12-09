"""Phase 2 facts for managed endpoints and saved Access Analyzer findings."""

from collections import Counter, defaultdict
from collections.abc import Mapping
from ipaddress import ip_network

from drystone.audit.data_access_archive import CLUSTER_AUTH_KEY
from drystone.audit.managed_exposure_archive import EKS, RDS
from drystone.core.evidence import CollectionStatus
from drystone.facts.network_paths import network_path
from drystone.facts.network_paths.endpoints import (
    ACLS,
    EIGWS,
    ENIS,
    GROUPS,
    IGWS,
    NATS,
    PREFIX_LISTS,
    ROUTES,
    SUBNETS,
    TGWS,
    VGWS,
    VPC_ENDPOINTS,
    _attribution,
    arn_parts,
    group_ids,
    records,
    text,
)
from drystone.facts.segmentation_services import observation

MANAGED = "drystone.facts.managed_exposure:managed_services"
POLICY = "drystone.facts.managed_exposure:opened_by_policy"
ANALYZERS = "accessanalyzer/analyzers"
FINDINGS = "accessanalyzer/findings"
CLUSTERS = "inventory/rds_clusters"
RDS_INVENTORY = "inventory/rds_instances"
EKS_INVENTORY = "inventory/eks_clusters"
_PATH_KEYS = (
    ENIS,
    GROUPS,
    ACLS,
    SUBNETS,
    ROUTES,
    IGWS,
    EIGWS,
    NATS,
    PREFIX_LISTS,
    TGWS,
    VGWS,
    VPC_ENDPOINTS,
)
MANAGED_KEYS = (RDS, EKS, CLUSTER_AUTH_KEY, CLUSTERS, RDS_INVENTORY, EKS_INVENTORY, *_PATH_KEYS)
POLICY_KEYS = (ANALYZERS, FINDINGS)


def _data(view, key, region):
    saved = view.get((key, region))
    if saved and saved[0].status is CollectionStatus.collected:
        return saved[0].data
    return None


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def _strings(value):
    if isinstance(value, (tuple, list)) and all(text(part) for part in value):
        return tuple(sorted(set(value)))
    return None


def _scope(view, keys, regions, region_filter):
    scope = (
        set(regions) if regions is not None else {r for k, r in view if k in keys and r != "global"}
    )
    return sorted(scope if region_filter is None else scope & {region_filter})


def _missing(view, region, key, resource=None):
    ref = (key, region)
    gap = f"{key} / {resource}" if resource else key
    return observation("coverage", region, "", (ref,) if ref in view else (), unknown=(gap,))


def _db_network_index(rows):
    by_network = defaultdict(set)
    for row in rows:
        name = text(row.get("DBInstanceIdentifier"))
        subnet_group = row.get("DBSubnetGroup")
        vpc = text(_get(subnet_group, "VpcId"))
        subnets = records(_get(subnet_group, "Subnets"))
        groups = records(row.get("VpcSecurityGroups"))
        if not (name and vpc and subnets and groups):
            continue
        subnet_ids = _strings([row.get("SubnetIdentifier") for row in subnets])
        vpc_groups = _strings([row.get("VpcSecurityGroupId") for row in groups])
        if subnet_ids and vpc_groups:
            database = (name, text(row.get("DBInstanceArn")))
            for subnet in subnet_ids:
                by_network[vpc, subnet, frozenset(vpc_groups)].add(database)
    return by_network


def _db_interfaces(view, region, rows):
    attributed = defaultdict(dict)
    # Include non-public instances as candidates: their presence can make an ENI ambiguous.
    by_network = _db_network_index(rows)
    for eni in records(_data(view, ENIS, region)) or ():
        if not (ident := text(eni.get("NetworkInterfaceId"))):
            continue
        requester = text(eni.get("RequesterId"))
        if requester == "amazon-rds":
            vpc, subnet = text(eni.get("VpcId")), text(eni.get("SubnetId"))
            groups = group_ids(records(eni.get("Groups")))
            candidates = by_network.get((vpc, subnet, groups), ())
            for database in candidates:
                attribution = "inferred_ambiguous" if len(candidates) > 1 else "inferred"
                attributed[database][ident] = dict(
                    interface=ident,
                    attribution=attribution,
                    subnet=subnet,
                    groups=tuple(sorted(groups)),
                    other_candidates=tuple(
                        sorted(other[0] for other in candidates if other != database)
                    ),
                )
        else:
            identity, basis = _attribution(eni, region)
            arn = arn_parts(requester)
            if identity and identity[0] == "rds" and arn and arn[3].startswith("db:"):
                attributed[identity[1], requester][ident] = dict(interface=ident, attribution=basis)
    return attributed


def _database_rows(view, region, rows, coverage):
    attributed = _db_interfaces(view, region, rows)
    entries = [view[key, region][0] for key in _PATH_KEYS if (key, region) in view]
    for row in rows:
        name = text(row.get("DBInstanceIdentifier"))
        flag = row.get("PubliclyAccessible")
        if not name or type(flag) is not bool:
            coverage.append(_missing(view, region, RDS, name))
            continue
        if not flag:
            continue
        subnet_group = row.get("DBSubnetGroup")
        vpc = text(_get(subnet_group, "VpcId"))
        port = _get(row.get("Endpoint"), "Port")
        port = port if type(port) is int and 1 <= port <= 65535 else None
        arn = text(row.get("DBInstanceArn"))
        candidates = attributed.get((name, arn), {})
        interfaces = sorted(candidates)
        refs = {(RDS, region)}
        if (ENIS, region) in view:
            refs.add((ENIS, region))
        paths = []
        reachable_refs = set()
        reachable = []
        for ident in interfaces if port else ():
            result = network_path(entries, "internet", ident, protocol="tcp", port=port)
            path_refs = {(ref["key"], ref["region"]) for ref in result["evidence_keys"]}
            refs.update(path_refs)
            verdict = result["verdict"] or "unknown"
            if verdict == "reachable":
                reachable.append(ident)
                reachable_refs.update(path_refs)
            else:
                paths.append((ident, verdict, result["paths"], result["visibility_limits"]))
        if reachable:
            reason = "reachable"
        elif not interfaces:
            reason = "unattributed"
        elif port is None:
            reason = "port_missing"
        else:
            reason = "unknown" if any(path[1] == "unknown" for path in paths) else "unreachable"
        yield observation(
            "managed_database",
            region,
            vpc,
            refs,
            resource=name,
            status="effective" if reason == "reachable" else "apparent",
            reason=reason,
            engine=text(row.get("Engine")),
            port=port,
            interfaces=tuple(reachable or interfaces),
            interface_attributions=tuple(candidates[ident] for ident in interfaces),
            reachable_evidence_keys=tuple(sorted({(RDS, region), *reachable_refs}))
            if reachable
            else (),
            paths=tuple(paths),
        )


def _valid_cidrs(values):
    try:
        return all(ip_network(cidr) for cidr in values)
    except ValueError:
        return False


def _cluster_rows(view, region, rows, coverage):
    for row in rows:
        name = text(row.get("name"))
        config = row.get("resourcesVpcConfig")
        public = _get(config, "endpointPublicAccess")
        if not name or type(public) is not bool:
            coverage.append(_missing(view, region, EKS, name))
            continue
        if not public:
            continue
        cidrs = _strings(_get(config, "publicAccessCidrs"))
        if cidrs is None or not _valid_cidrs(cidrs):
            cidrs = None
            coverage.append(_missing(view, region, EKS, name))
        yield observation(
            "eks_endpoint",
            region,
            text(config.get("vpcId")),
            ((EKS, region),),
            resource=name,
            cidrs=cidrs,
            private=config.get("endpointPrivateAccess"),
            status="world_open" if cidrs and "0.0.0.0/0" in cidrs else "public_endpoint",
        )


def _inventory_count(view, key, region):
    data = _data(view, key, region)
    rows = records(_get(data, "resources"))
    count = _get(data, "count")
    return count if rows is not None and type(count) is int and len(rows) == count else None


def _absence(view, region, db, eks):
    refs = []
    clusters = records(_data(view, CLUSTER_AUTH_KEY, region))
    for detailed, rows, inventory in (
        (RDS, db, RDS_INVENTORY),
        (EKS, eks, EKS_INVENTORY),
        (CLUSTER_AUTH_KEY, clusters, CLUSTERS),
    ):
        count = _inventory_count(view, inventory, region)
        if rows is not None and not rows and not count:
            refs.append((detailed, region))
        elif (detailed, region) not in view and count == 0:
            refs.append((inventory, region))
        else:
            return ()
    return tuple(refs)


def managed_services(view, *, regions=None, region_filter=None, priority_ports=()):
    scope = _scope(view, MANAGED_KEYS, regions, region_filter)
    rows, coverage, absence = [], [], []
    for region in scope:
        db = records(_data(view, RDS, region))
        eks = records(_data(view, EKS, region))
        for key, listing, reader in ((RDS, db, _database_rows), (EKS, eks, _cluster_rows)):
            if listing is None:
                coverage.append(_missing(view, region, key))
            else:
                rows.extend(reader(view, region, listing, coverage))
        absence.append(_absence(view, region, db, eks))

    def order(row):
        values = row["values"]
        if values["status"] == "effective":
            rank = 0 if values["port"] in priority_ports else 1
        else:
            rank = {"world_open": 3, "public_endpoint": 4, "apparent": 2}[values["status"]]
        return rank, values["resource"], row["region"]

    rows.sort(key=order)
    coverage.sort(key=lambda row: (row["region"], row["values"]["unknown"]))
    return dict(
        rows=rows,
        counts=dict(Counter(row["values"]["status"] for row in rows)),
        coverage=coverage,
        not_applicable={"evidence_keys": tuple(ref for refs in absence for ref in refs)}
        if regions is not None and region_filter is None and absence and all(absence)
        else None,
    )


def _active_analyzers(listing, region):
    active = set()
    for row in listing:
        if not text(row.get("type")) or not text(row.get("status")):
            return None
        if row["type"] not in ("ACCOUNT", "ORGANIZATION") or row["status"] != "ACTIVE":
            continue
        arn = text(row.get("arn"))
        parts = arn_parts(arn)
        if (
            not parts
            or parts[:2] != ("access-analyzer", region)
            or not parts[3].startswith("analyzer/")
        ):
            return None
        active.add(arn)
    return active


def opened_by_policy(view, *, regions=None, region_filter=None):
    """Use a complete regional ListFindings summary list with an analyzerArn per row.

    The base snapshot only lists analyzers. Missing findings are a visibility limit,
    not an empty findings listing and not evidence that resource policies are closed.
    """
    rows, limitations = [], []
    for region in _scope(view, POLICY_KEYS, regions, region_filter):
        analyzer_ref, finding_ref = (ANALYZERS, region), (FINDINGS, region)
        refs = tuple(ref for ref in (analyzer_ref, finding_ref) if ref in view)
        listing = records(_data(view, ANALYZERS, region))
        active = _active_analyzers(listing, region) if listing is not None else None
        findings = records(_data(view, FINDINGS, region))
        if active is None:
            limitations.append(observation("analyzers_missing", region, "", refs))
        elif not active:
            limitations.append(observation("no_active_analyzer", region, "", (analyzer_ref,)))
        elif findings is None:
            limitations.append(observation("findings_missing", region, "", refs))
        else:
            malformed = False
            for finding in findings:
                analyzer = text(finding.get("analyzerArn"))
                status = text(finding.get("status"))
                if not analyzer or status not in ("ACTIVE", "ARCHIVED", "RESOLVED"):
                    malformed = True
                    continue
                if (
                    analyzer not in active
                    or status != "ACTIVE"
                    or finding.get("findingType", "ExternalAccess") != "ExternalAccess"
                ):
                    continue
                resource, ident = text(finding.get("resource")), text(finding.get("id"))
                if not resource or not ident:
                    malformed = True
                    continue
                principal = finding.get("principal")
                principals = (
                    tuple(
                        sorted(
                            f"{key}={value}"
                            for key, value in principal.items()
                            if isinstance(key, str) and text(value)
                        )
                    )
                    if isinstance(principal, Mapping)
                    else ()
                )
                public = finding.get("isPublic")
                rows.append(
                    observation(
                        "external_finding",
                        region,
                        "",
                        refs,
                        resource=resource,
                        finding=ident,
                        analyzer=analyzer,
                        resource_type=text(finding.get("resourceType")),
                        principals=principals,
                        actions=_strings(finding.get("action")) or (),
                        status="public"
                        if public is True
                        else "external"
                        if public is False
                        else "unknown",
                    )
                )
            if malformed:
                limitations.append(observation("findings_incomplete", region, "", refs))
    rows.sort(
        key=lambda row: (
            row["values"]["resource"],
            row["region"],
            row["values"]["analyzer"],
            row["values"]["finding"],
        )
    )
    return dict(
        rows=rows,
        counts={
            "findings": len(rows),
            "resources": len({row["values"]["resource"] for row in rows}),
        },
        coverage=[],
        limitations=limitations,
    )
