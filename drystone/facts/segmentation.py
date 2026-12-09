"""Phase 3 observations and their regional evidence dependencies."""

from collections import Counter, defaultdict
from collections.abc import Mapping

from drystone.core.evidence import CollectionStatus
from drystone.facts.network import build_network_map
from drystone.facts.network_paths.endpoints import (
    ACLS,
    EIGWS,
    ENIS,
    GROUPS,
    IGWS,
    LAMBDA,
    NATS,
    PEERS,
    PREFIX_LISTS,
    ROUTES,
    SUBNETS,
    TGWS,
    VGWS,
    VPC_ENDPOINTS,
    Evidence,
    records,
    text,
)
from drystone.facts.network_paths.routing import (
    inspect_table_routes,
    network,
    subnet_tier,
    table_association,
)
from drystone.facts.segmentation_acls import inspect_acl
from drystone.facts.segmentation_connections import FACT as CONNECTIONS
from drystone.facts.segmentation_connections import SOURCE_KEYS as CONNECTIONS_KEYS
from drystone.facts.segmentation_connections import external_connections
from drystone.facts.segmentation_environments import FACT as ENVIRONMENTS
from drystone.facts.segmentation_environments import SOURCE_KEYS as ENVIRONMENT_KEYS
from drystone.facts.segmentation_environments import environment_separation
from drystone.facts.segmentation_security_groups import (
    GROUP_INVENTORY,
    GroupAttachments,
    inspect_rule,
    inventory_groups,
)
from drystone.facts.segmentation_sensitive import FACT as SENSITIVE
from drystone.facts.segmentation_sensitive import SOURCE_KEYS as SENSITIVE_KEYS
from drystone.facts.segmentation_sensitive import effective_segmentation
from drystone.facts.segmentation_services import (
    BUCKETS,
    ENDPOINT_KEYS,
    ENDPOINTS,
    INSPECTION,
    INSPECTION_KEYS,
    network_inspection,
    observation,
    private_endpoints,
    source_rows,
)

VPCS = "ec2/vpcs"
DESIGN = "drystone.facts.segmentation:network_design"
NACLS = "drystone.facts.segmentation:network_acls"
INGRESS = "drystone.facts.segmentation:security_group_ingress"
EGRESS = "drystone.facts.segmentation:security_group_egress"
HYGIENE = "drystone.facts.segmentation:security_group_hygiene"
ROUTING = "drystone.facts.segmentation:internal_routes"
ITEM_FACTS = {
    "3.1": DESIGN,
    "3.2": NACLS,
    "3.3": INGRESS,
    "3.4": EGRESS,
    "3.5": SENSITIVE,
    "3.6": HYGIENE,
    "3.7": ROUTING,
    "3.8": CONNECTIONS,
    "3.9": ENDPOINTS,
    "3.10": ENVIRONMENTS,
    "3.11": INSPECTION,
}
TIER_KEYS = (SUBNETS, ROUTES, IGWS, EIGWS, NATS, PREFIX_LISTS)
SG_RULE_KEYS = (GROUP_INVENTORY, GROUPS, ENIS, VPCS, PREFIX_LISTS, LAMBDA)
SOURCE_KEYS = {
    DESIGN: (VPCS, ENIS, *TIER_KEYS),
    NACLS: (ACLS,),
    INGRESS: SG_RULE_KEYS,
    EGRESS: SG_RULE_KEYS,
    SENSITIVE: SENSITIVE_KEYS,
    CONNECTIONS: CONNECTIONS_KEYS,
    ENDPOINTS: ENDPOINT_KEYS,
    ENVIRONMENTS: ENVIRONMENT_KEYS,
    INSPECTION: INSPECTION_KEYS,
    HYGIENE: (GROUP_INVENTORY, GROUPS, ENIS, LAMBDA, *TIER_KEYS),
    ROUTING: (
        SUBNETS,
        ROUTES,
        IGWS,
        EIGWS,
        NATS,
        PEERS,
        ENIS,
        TGWS,
        VGWS,
        VPC_ENDPOINTS,
        PREFIX_LISTS,
    ),
}


def _rows(view, key, region):
    observed = view.get((key, region))
    if observed and observed[0].status is CollectionStatus.collected:
        data = observed[0].data
        return inventory_groups(data) if key == GROUP_INVENTORY else records(data)
    return None


def _identified(rows, identity):
    if rows is None or any(not text(row.get(identity)) for row in rows):
        return None
    if len({row[identity] for row in rows}) != len(rows):
        return None
    return sorted(rows, key=lambda row: row[identity])


def _row(kind, region, vpc, keys, **values):
    return {
        "kind": kind,
        "region": region,
        "vpc": vpc,
        "values": values,
        "evidence_keys": tuple(sorted({(key, region) for key in keys})),
    }


def _hints(row):
    tags = sorted(
        (tag["Key"], tag["Value"])
        for tag in records(row.get("Tags")) or ()
        if text(tag.get("Key")) and text(tag.get("Value"))
    )
    hints = [f"{key}={value}" for key, value in tags]
    if name := text(row.get("Name")):
        hints.insert(0, f"Name={name}")
    return ", ".join(hints)


def _subnet_cidrs(subnet):
    cidrs = {text(subnet.get("CidrBlock"))}
    cidrs.update(
        text(row.get("Ipv6CidrBlock"))
        for row in records(subnet.get("Ipv6CidrBlockAssociationSet")) or ()
    )
    return ", ".join(sorted(cidrs - {""}))


def _table_data(evidence, region, table):
    routes = None if table is None else records(table.get("Routes"))
    inspected = tuple(inspect_table_routes(evidence, region, table)) if routes is not None else ()
    egress = {way for _, way in inspected if way} if routes is not None else {"unknown"}
    if any(not route.detail["destination"] or not route.detail["state"] for route, _ in inspected):
        egress.add("unknown")
    # Only internet-route candidates affect the tier or the main table's egress check.
    refs = {ROUTES} | {key for route, way in inspected if way for key, _ in route.refs}
    # Include evidence that ruled out a configured internet target as well.
    refs.update(
        key for route, _ in inspected for key, _ in route.refs if key in (IGWS, EIGWS, NATS)
    )
    return inspected, egress, refs


def _subnet_tables(subnets, tables):
    for subnet in subnets or ():
        vpc = text(subnet.get("VpcId"))
        table, association = table_association(tables, subnet) if vpc else (None, None)
        yield subnet, vpc, table, association


def _vpc_topology(entry, vpcs):
    # Keep only the topology fields this observation reads, with validated CIDR shapes.
    projected = []
    for vpc in vpcs:
        row = {"VpcId": vpc["VpcId"], "CidrBlock": text(vpc.get("CidrBlock"))}
        for field in ("CidrBlock", "Ipv6CidrBlock"):
            key = f"{field}AssociationSet"
            row[key] = [{field: text(assoc.get(field))} for assoc in records(vpc.get(key)) or ()]
        projected.append(row)
    return build_network_map([entry.model_copy(update={"data": projected})])["regions"][
        entry.region
    ]["vpcs"]


def network_design(view, evidence, region):
    vpcs = _identified(_rows(view, VPCS, region), "VpcId")
    interfaces = _identified(_rows(view, ENIS, region), "NetworkInterfaceId")
    if interfaces is not None and any(not text(eni.get("VpcId")) for eni in interfaces):
        interfaces = None
    # Use the topology fact for VPC CIDRs. Routing below
    # uses T12's effective association and validation rather than the older topology heuristic.
    mapped = _vpc_topology(view[VPCS, region][0], vpcs) if vpcs is not None else {}
    by_vpc = defaultdict(list)
    for eni in interfaces or ():
        by_vpc[eni["VpcId"]].append(eni)
    for vpc in vpcs or ():
        identifier = vpc["VpcId"]
        yield _row(
            "vpc",
            region,
            identifier,
            (VPCS, ENIS),
            cidrs=", ".join(mapped[identifier]["cidr_blocks"]),
            default=vpc.get("IsDefault") if type(vpc.get("IsDefault")) is bool else None,
            interfaces=len(by_vpc[identifier]) if interfaces is not None else None,
            hint=_hints(vpc),
        )
        if vpc.get("IsDefault") is True:
            for eni in by_vpc[identifier]:
                attachment = eni.get("Attachment")
                instance = (
                    text(attachment.get("InstanceId")) if isinstance(attachment, Mapping) else ""
                )
                yield _row(
                    "default_vpc_with_resources",
                    region,
                    identifier,
                    (VPCS, ENIS),
                    interface=eni["NetworkInterfaceId"],
                    instance=instance,
                )
    yield from subnet_observations(evidence, region)


def subnet_observations(evidence, region):
    subnets = _identified(evidence.rows(SUBNETS, region), "SubnetId")
    tables = _identified(evidence.rows(ROUTES, region), "RouteTableId")
    cache = {}
    for subnet, vpc, table, _ in sorted(
        _subnet_tables(subnets, tables),
        key=lambda row: (row[1], text(row[0].get("AvailabilityZone")), row[0]["SubnetId"]),
    ):
        identifier = text(table.get("RouteTableId")) if table is not None else ""
        if identifier not in cache:
            cache[identifier] = _table_data(evidence, region, table if identifier else None)
        _, egress, refs = cache[identifier]
        yield _row(
            "subnet",
            region,
            vpc,
            refs | {SUBNETS},
            subnet=subnet["SubnetId"],
            az=text(subnet.get("AvailabilityZone")),
            table=identifier,
            tier=subnet_tier(egress),
            cidr=_subnet_cidrs(subnet),
            hint=_hints(subnet),
        )


def network_acls(_view, evidence, region):
    for acl in _identified(evidence.rows(ACLS, region), "NetworkAclId") or ():
        identifier, vpc = acl["NetworkAclId"], text(acl.get("VpcId"))
        restrictions, shadowed = inspect_acl(acl)
        associations = _identified(records(acl.get("Associations")), "SubnetId")
        yield _row(
            "acl",
            region,
            vpc,
            (ACLS,),
            acl=identifier,
            default=acl.get("IsDefault") if type(acl.get("IsDefault")) is bool else None,
            associations=len(associations) if associations is not None else None,
            **{f"{d}{v}": restrictions.get((v, d == "out")) for d in ("in", "out") for v in (4, 6)},
        )
        for association in associations or ():
            yield _row(
                "acl_association",
                region,
                vpc,
                (ACLS,),
                acl=identifier,
                subnet=association["SubnetId"],
            )
        for deny in shadowed:
            yield _row("nacl_deny_shadowed", region, vpc, (ACLS,), acl=identifier, **deny)


def internal_routes(_view, evidence, region):
    tables = _identified(evidence.rows(ROUTES, region), "RouteTableId")
    subnets = _identified(evidence.rows(SUBNETS, region), "SubnetId")
    for subnet, vpc, table, association in _subnet_tables(subnets, tables):
        yield _row(
            "subnet_table",
            region,
            vpc,
            (SUBNETS, ROUTES),
            subnet=subnet["SubnetId"],
            table=text(table.get("RouteTableId")) if table is not None else "",
            association=association,
        )
    grouped = defaultdict(list)
    for table in tables or ():
        grouped[text(table.get("VpcId"))].append(table)
    for vpc, group in sorted(grouped.items()):
        main, _ = table_association(group, {"VpcId": vpc}, main_only=True)
        if main is None:
            yield _row("main_table", region, vpc, (ROUTES,), table="", egress=None)
        for table in group:
            inspected, egress, refs = _table_data(evidence, region, table)
            identifier = table["RouteTableId"]
            if table is main:
                ways = sorted(egress - {"unknown"})
                yield _row(
                    "main_table",
                    region,
                    vpc,
                    refs,
                    table=identifier,
                    egress=True if ways else None if "unknown" in egress else False,
                )
            for route, way in sorted(
                inspected, key=lambda row: (row[0].detail["destination"], row[0].detail["target"])
            ):
                detail = dict(
                    table=identifier,
                    destination=route.detail["destination"],
                    target=route.detail["target"],
                )
                if route.detail["state"] == "blackhole":
                    yield _row("blackhole", region, vpc, (ROUTES,), **detail)
                if route.rule == "deleted_route_target":
                    yield _row(
                        "deleted_route_target",
                        region,
                        vpc,
                        (key for key, _ in route.refs),
                        **detail,
                    )
                if table is main and way and way != "unknown":
                    yield _row(
                        "main_route_table_internet_egress",
                        region,
                        vpc,
                        (key for key, _ in route.refs),
                        **detail,
                        way=way,
                    )


class _GroupRegion:
    def __init__(self, view, evidence, region):
        self.region = region
        self.evidence = evidence
        inventory = _identified(_rows(view, GROUP_INVENTORY, region), "GroupId")
        self.groups = {group["GroupId"]: group for group in inventory or ()}
        interfaces = _identified(evidence.rows(ENIS, region), "NetworkInterfaceId")
        self.attachments = GroupAttachments(interfaces)
        rules = _identified(evidence.rows(GROUPS, region), "SecurityGroupRuleId")
        self.rules = defaultdict(list)
        self.rules_complete = rules is not None and all(text(rule.get("GroupId")) for rule in rules)
        for rule in rules or ():
            if group := text(rule.get("GroupId")):
                self.rules[group].append(rule)
        self.identifiers = sorted(
            self.groups.keys() | self.rules.keys() | self.attachments.by_group.keys()
        )
        vpcs = _identified(_rows(view, VPCS, region), "VpcId")
        topology = _vpc_topology(view[VPCS, region][0], vpcs) if vpcs is not None else {}
        self.networks = {
            vpc: tuple(
                cidr for value in info["cidr_blocks"] if (cidr := network(value)) is not None
            )
            for vpc, info in topology.items()
        }

    def vpc(self, group):
        if vpc := text(self.groups.get(group, {}).get("VpcId")):
            return vpc
        vpcs = {text(eni.get("VpcId")) for eni in self.attachments.by_group[group]}
        return next(iter(vpcs)) if len(vpcs) == 1 else ""

    def row(self, kind, group, keys, **values):
        vpc = self.vpc(group)
        metadata = self.groups.get(group, {})
        refs = set(keys)
        if metadata:
            refs.add(GROUP_INVENTORY)
        if vpc and not text(metadata.get("VpcId")):
            refs.add(ENIS)
        return _row(
            kind,
            self.region,
            vpc,
            refs,
            group=group,
            group_name=text(metadata.get("GroupName")),
            **values,
        )

    def inspect(self, rule):
        return inspect_rule(
            rule, self.evidence, self.region, self.networks.get(self.vpc(rule["GroupId"]), ())
        )

    def detail(self, kind, rule, inspected):
        refs = {GROUPS}
        if inspected.has_cidr:
            refs.add(VPCS)
        if inspected.prefix:
            refs.add(PREFIX_LISTS)
        return self.row(
            kind,
            rule["GroupId"],
            refs,
            rule=rule["SecurityGroupRuleId"],
            selector=inspected.source,
            protocol="all_traffic"
            if inspected.all_protocols
            else text(rule.get("IpProtocol")) or inspected.protocol,
            ports="all_ports" if inspected.all_ports else inspected.span,
            description=text(rule.get("Description")).strip(),
            covers_vpc=inspected.covers_vpc,
            world=inspected.world,
            whole_vpc_all_traffic=inspected.covers_vpc
            and inspected.all_protocols
            and not inspected.unresolved_prefix,
        )

    def attached(self, group, tiers=None):
        for eni in self.attachments.by_group[group]:
            tier = tiers.get(eni["NetworkInterfaceId"]) if tiers is not None else None
            if tiers is not None and tier is None:
                continue
            for resource, refs in self.attachments.resources(self.evidence, self.region, eni):
                values = dict(interface=eni["NetworkInterfaceId"], resource=resource)
                if tier is None:
                    yield self.row("security_group_attachment", group, refs, **values)
                else:
                    yield self.row(
                        "security_group_tier_attachment",
                        group,
                        refs | {key for key, _ in tier["evidence_keys"]},
                        **values,
                        subnet=tier["values"]["subnet"],
                        tier=tier["values"]["tier"],
                    )


def security_group_ingress(view, evidence, region):
    observed = _GroupRegion(view, evidence, region)
    for group in observed.identifiers:
        show_attachments = False
        for rule in observed.rules[group]:
            if rule.get("IsEgress") is not False:
                continue
            inspected = observed.inspect(rule)
            if inspected.broad:
                yield observed.detail("broad_ingress", rule, inspected)
                show_attachments = True
            if inspected.unresolved_prefix:
                yield observed.detail("prefix_not_evaluated", rule, inspected)
        if show_attachments:
            yield observed.row(
                "security_group_attachments",
                group,
                (ENIS,),
                attachments=observed.attachments.count(group),
            )
            yield from observed.attached(group)


def security_group_egress(view, evidence, region):
    observed = _GroupRegion(view, evidence, region)
    for group in observed.identifiers:
        details = []
        proven_world = set()
        broad = uncertain = False
        refs = {GROUPS}
        for rule in observed.rules[group]:
            if rule.get("IsEgress") is not True:
                uncertain |= rule.get("IsEgress") is not False
                continue
            inspected = observed.inspect(rule)
            detail = observed.detail("security_group_egress_rule", rule, inspected)
            details.append(detail)
            refs.update(key for key, _ in detail["evidence_keys"])
            if inspected.world and inspected.all_protocols:
                proven_world.update({PREFIX_LISTS} if inspected.prefix else {GROUPS})
            broad |= inspected.broad
            uncertain |= inspected.unresolved_prefix or inspected.incomplete
            if inspected.unresolved_prefix:
                details.append(observed.detail("prefix_not_evaluated", rule, inspected))
        if proven_world:
            # Positive proof does not depend on coverage of other rules or all attachments.
            proof = {GROUPS} if GROUPS in proven_world else {GROUPS, PREFIX_LISTS}
            yield observed.row("unrestricted_security_group_egress", group, proof)
            classification = "unrestricted"
        elif broad:
            classification = "broad"
        elif uncertain or not observed.rules_complete:
            classification = "unknown"
        else:
            classification = "restricted"
        yield observed.row(
            "security_group_egress",
            group,
            refs | {ENIS},
            classification=classification,
            attachments=observed.attachments.count(group),
        )
        yield from details
        yield from observed.attached(group)


def security_group_hygiene(view, evidence, region):
    observed = _GroupRegion(view, evidence, region)
    subnets = {row["values"]["subnet"]: row for row in subnet_observations(evidence, region)}
    for group in observed.identifiers:
        rules = observed.rules[group]
        interfaces = observed.attachments.by_group[group]
        if observed.groups.get(group, {}).get("GroupName") == "default" and (rules or interfaces):
            refs = ({GROUPS} if rules else set()) | ({ENIS} if interfaces else set())
            yield observed.row("default_security_group_in_use_or_with_rules", group, refs)
        if group in observed.groups and observed.attachments.count(group) == 0:
            yield observed.row("unattached_security_group", group, (ENIS,))
        for rule in rules:
            if not text(rule.get("Description")).strip():
                egress = rule.get("IsEgress")
                yield observed.row(
                    "security_group_rule_without_description",
                    group,
                    (GROUPS,),
                    rule=rule["SecurityGroupRuleId"],
                    direction="outbound"
                    if egress is True
                    else "inbound"
                    if egress is False
                    else "unknown",
                )
        matches = {}
        for eni in interfaces:
            subnet = subnets.get(text(eni.get("SubnetId")))
            if (
                subnet
                and subnet["vpc"] == eni.get("VpcId")
                and subnet["values"]["tier"] != "unknown"
            ):
                matches[eni["NetworkInterfaceId"]] = subnet
        tiers = sorted({row["values"]["tier"] for row in matches.values()})
        if len(tiers) > 1:
            refs = {key for row in matches.values() for key, _ in row["evidence_keys"]}
            yield observed.row(
                "security_group_cross_tier", group, refs | {ENIS}, tiers=tuple(tiers)
            )
            yield from observed.attached(group, matches)


FACTS = {
    DESIGN: network_design,
    NACLS: network_acls,
    INGRESS: security_group_ingress,
    EGRESS: security_group_egress,
    HYGIENE: security_group_hygiene,
    ROUTING: internal_routes,
    ENDPOINTS: private_endpoints,
    INSPECTION: network_inspection,
}


def segmentation_fact(
    name,
    view,
    *,
    regions=None,
    region_filter=None,
    vpc_filter=None,
    resources=None,
    account_id=None,
):
    if name == CONNECTIONS:
        return external_connections(
            view,
            regions=regions,
            region_filter=region_filter,
            vpc_filter=vpc_filter,
            account_id=account_id,
        )
    if name == ENVIRONMENTS:
        return environment_separation(
            view,
            regions=regions,
            region_filter=region_filter,
            vpc_filter=vpc_filter,
            account_id=account_id,
        )
    if name == SENSITIVE:
        return effective_segmentation(
            view,
            regions=regions,
            region_filter=region_filter,
            vpc_filter=vpc_filter,
            resources=resources,
            account_id=account_id,
        )
    scope = sorted(
        set(regions)
        if regions is not None
        else {region for _, region in view if region != "global"}
    )
    if region_filter is not None:
        scope = [region for region in scope if region == region_filter]
    keys = SOURCE_KEYS[name]
    evidence = Evidence(
        entry for (key, region), (entry, _) in view.items() if key in keys and region in scope
    )
    observations = []
    coverage = []
    for region in scope:
        observations.extend(
            row
            for row in FACTS[name](view, evidence, region)
            if vpc_filter is None or row["vpc"] == vpc_filter
        )
        refs = tuple((key, "global" if key == BUCKETS else region) for key in keys)
        read = source_rows if name == ENDPOINTS else _rows
        coverage.append(
            observation(
                "coverage",
                region,
                "",
                refs,
                unknown=tuple(key for key, where in refs if read(view, key, where) is None),
            )
        )
    propose = (
        name == DESIGN
        and regions is not None
        and bool(scope)
        and region_filter is None
        and vpc_filter is None
        and all(_rows(view, ENIS, region) in ([], ()) for region in scope)
    )
    counts = Counter(row["kind"] for row in observations)
    if name == EGRESS:
        counts.update(
            f"egress_{row['values']['classification']}"
            for row in observations
            if row["kind"] == "security_group_egress"
        )
    return {
        "counts": dict(counts),
        "rows": observations,
        "coverage": coverage,
        "not_applicable": {
            "items": tuple(f"3.{n}" for n in range(2, 8)),
            "reason": "no_network_interfaces_in_confirmed_regions",
            "evidence_keys": tuple((ENIS, region) for region in scope),
        }
        if propose
        else None,
    }
