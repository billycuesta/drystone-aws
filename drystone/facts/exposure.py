"""Phase 2 internet exposure observations derived from saved evidence."""

from collections import Counter, defaultdict
from collections.abc import Mapping

from drystone.core.evidence import CollectionStatus
from drystone.facts import api_exposure as apis
from drystone.facts import certificates
from drystone.facts import edge_protection as edge
from drystone.facts import internet_egress as egress
from drystone.facts import load_balancer_exposure as balancers
from drystone.facts import managed_exposure as managed
from drystone.facts import orphaned_dns as dns
from drystone.facts import public_storage as storage
from drystone.facts.network_paths import network_path
from drystone.facts.network_paths.endpoints import (
    ACLS,
    ENIS,
    GROUPS,
    LAMBDA,
    NAT_GATEWAY_INTERFACE_TYPES,
    PEERS,
    SUBNETS,
    TGWS,
    VGWS,
    VPC_ENDPOINTS,
    Evidence,
    _attribution,
    records,
    text,
)
from drystone.facts.network_paths.layers import acl_for
from drystone.facts.network_paths.ports import union
from drystone.facts.network_paths.routing import ip, public_ipv6
from drystone.facts.segmentation import TIER_KEYS, subnet_observations
from drystone.facts.segmentation_acls import inspect_acl, parse_acl_rule
from drystone.facts.segmentation_security_groups import GroupAttachments, inspect_rule
from drystone.facts.segmentation_services import observation

ITEM_FACTS = {
    "2.1": "drystone.facts.exposure:public_entry_points",
    "2.2": "drystone.facts.exposure:open_security_groups",
    "2.3": "drystone.facts.exposure:public_subnet_filtering",
    "2.4": "drystone.facts.exposure:effective_exposure",
    "2.5": "drystone.facts.exposure:administration_and_data_ports",
    "2.6": storage.FACT,
    "2.7": apis.FACT,
    "2.8": managed.MANAGED,
    "2.9": managed.POLICY,
    "2.10": edge.FACT,
    "2.11": "drystone.facts.load_balancer_exposure:listener_tls",
    "2.12": certificates.FACT,
    "2.13": egress.FACT,
    "2.14": dns.FACT,
}
INSTANCES = "inventory/ec2_instances"
EC2_INSTANCES = "ec2/instances"
ADDRESSES = "inventory/ec2_addresses"
_PATH_KEYS = tuple(
    dict.fromkeys((ENIS, GROUPS, ACLS, *TIER_KEYS, ADDRESSES, INSTANCES, EC2_INSTANCES))
)
_LB_PATH_KEYS = (*_PATH_KEYS, *balancers.BALANCER_KEYS)
SOURCE_KEYS = {
    ITEM_FACTS["2.1"]: (*_LB_PATH_KEYS, *apis.SOURCE_KEYS, edge.CF),
    ITEM_FACTS["2.2"]: (GROUPS, ENIS, LAMBDA),
    ITEM_FACTS["2.3"]: (*TIER_KEYS, ACLS),
    ITEM_FACTS["2.4"]: (*_LB_PATH_KEYS, PEERS, TGWS, VGWS, VPC_ENDPOINTS),
    ITEM_FACTS["2.5"]: _PATH_KEYS,
    storage.FACT: storage.SOURCE_KEYS,
    apis.FACT: apis.SOURCE_KEYS,
    managed.MANAGED: managed.MANAGED_KEYS,
    managed.POLICY: managed.POLICY_KEYS,
    edge.FACT: edge.SOURCE_KEYS,
    ITEM_FACTS["2.11"]: (*balancers.BALANCER_KEYS, *edge.TLS_REGIONAL_KEYS, edge.CF),
    certificates.FACT: certificates.SOURCE_KEYS,
    egress.FACT: egress.SOURCE_KEYS,
    dns.FACT: dns.SOURCE_KEYS,
}
ADMIN_PORTS = (22, 23, 445, 3389, 5900, 5985, 5986)
DATA_PORTS = (1433, 1521, 2049, 3306, 5432, 5439, 6379, 9200, 9300, 11211, 27017)
_EDGE_TYPES = {"load_balancer", "network_load_balancer", "gateway_load_balancer"}
_DATA_SERVICES = {"rds", "elasticfilesystem", "elasticache", "opensearch", "redshift", "fsx"}


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def _identified(rows, member):
    if rows is None or any(not text(row.get(member)) for row in rows):
        return None
    indexed = {row[member]: row for row in rows}
    return indexed if len(indexed) == len(rows) else None


def _inventory(entry, member):
    rows = records(_get(entry, "resources"))
    if rows is not None and _get(entry, "count") in (None, len(rows)):
        return _identified(rows, member)
    return None


def _open_rules(evidence, region):
    rules = _identified(evidence.rows(GROUPS, region), "SecurityGroupRuleId")
    for identifier, rule in sorted((rules or {}).items()):
        if rule.get("IsEgress") is not False or not text(rule.get("GroupId")):
            continue
        if not (rule.get("CidrIpv4") == "0.0.0.0/0" or rule.get("CidrIpv6") == "::/0"):
            continue
        inspected = inspect_rule(rule, evidence, region, ())
        if inspected.world:
            yield identifier, rule, inspected


def _group_rows(evidence, region):
    enis = _identified(evidence.rows(ENIS, region), "NetworkInterfaceId")
    attachments = GroupAttachments(None if enis is None else [enis[key] for key in sorted(enis)])
    for identifier, rule, inspected in _open_rules(evidence, region):
        group = rule["GroupId"]
        items = attachments.by_group[group]
        vpcs = {text(eni.get("VpcId")) for eni in items}
        vpc = next(iter(vpcs)) if len(vpcs) == 1 else ""
        count = attachments.count(group)
        yield observation(
            "open_group",
            region,
            vpc,
            ((GROUPS, region), (ENIS, region)),
            rule=identifier,
            group=group,
            selector=inspected.source,
            protocol="all_traffic" if inspected.all_protocols else rule.get("IpProtocol"),
            ports="all_ports" if inspected.all_ports else inspected.span,
            attachments=count,
            exposure="none" if count == 0 else "apparent",
        )
        for eni in items:
            for resource, refs in attachments.resources(evidence, region, eni):
                yield observation(
                    "group_attachment",
                    region,
                    text(eni.get("VpcId")),
                    ((key, region) for key in refs | {GROUPS}),
                    group=group,
                    rule=identifier,
                    interface=eni["NetworkInterfaceId"],
                    resource=resource or eni["NetworkInterfaceId"],
                )


def _subnet_rows(evidence, region):
    for row in subnet_observations(evidence, region):
        values = row["values"]
        if values["tier"] != "public":
            continue
        refs = (*row["evidence_keys"], (ACLS, region))
        acl = acl_for(
            evidence.rows(ACLS, region), {"VpcId": row["vpc"], "SubnetId": values["subnet"]}
        )
        acl_id = text(_get(acl, "NetworkAclId"))
        yield observation("public_subnet", region, row["vpc"], refs, **values, acl=acl_id)
        if not acl_id:
            continue
        _, shadowed = inspect_acl(acl)
        entries = []
        for source in records(acl.get("Entries")) or ():
            try:
                entries.append((parse_acl_rule(source), source))
            except ValueError:
                continue  # No rule details can be asserted for this unreadable entry.
        for rule, source in sorted(
            entries, key=lambda pair: (pair[0].egress, pair[0].version, pair[0].number)
        ):
            if rule.number >= 32767:
                continue  # The default deny is described once, in the fact summary.
            yield observation(
                "internet_acl_rule",
                region,
                row["vpc"],
                refs,
                subnet=values["subnet"],
                acl=acl_id,
                rule=rule.number,
                direction="outbound" if rule.egress else "inbound",
                action=source["RuleAction"],
                cidr=source["CidrBlock" if rule.version == 4 else "Ipv6CidrBlock"],
                protocol=source["Protocol"],
                ports=rule.box[2] if rule.box[1] in ((6, 6), (17, 17)) else (),
            )
        for deny in shadowed:
            yield observation(
                "internet_acl_shadow",
                region,
                row["vpc"],
                refs,
                acl=acl_id,
                subnet=values["subnet"],
                **deny,
            )


def _public_addresses(eni, evidence, region):
    addresses, uncertain = set(), False
    for row in (eni, *(records(eni.get("PrivateIpAddresses")) or ())):
        value = _get(row.get("Association"), "PublicIp")
        if (address := ip(value)) is not None and address.version == 4:
            addresses.add(str(address))
        elif value or ("Association" in row and not isinstance(row["Association"], Mapping)):
            uncertain = True
    if "PrivateIpAddresses" in eni and records(eni["PrivateIpAddresses"]) is None:
        uncertain = True
    ipv6 = records(eni.get("Ipv6Addresses", ()))
    uncertain |= ipv6 is None
    values = [row.get("Ipv6Address") for row in ipv6 or ()]
    if "Ipv6Address" in eni:
        values.append(eni["Ipv6Address"])
    for value in values:
        address = ip(value)
        if (
            address is None
            or address.version != 6
            or not text(eni.get("SubnetId"))
            or not text(eni.get("VpcId"))
        ):
            uncertain = True
            continue
        public, state = public_ipv6(evidence, region, eni, address)
        if public is not None or state == "unknown":
            addresses.add(str(address))  # An unverified global IPv6 address is only apparent.
        uncertain |= state == "unknown"
    return addresses, uncertain


def _watched_ports(allowed, candidates):
    return tuple(
        port
        for port in candidates
        if any(
            start <= port <= end
            for protocol in ("tcp", "udp")
            for start, end in allowed.get(protocol, ())
        )
    )


def _priority(row):
    values = row["values"]
    return (
        0
        if values["admin_ports"] or values["data_ports"]
        else 1
        if values["exposure"] == "effective"
        else 3
        if row["kind"] == "api_entry_point" and values["exposure"] == "none"
        else 2,
        {"data": 0, "compute": 1, "edge": 2}[values["resource_kind"]],
        values["resource"],
        row["region"],
    )


class _ExposureRegion:
    def __init__(self, view, evidence, region):
        self.region = region
        self.evidence = evidence
        self.entries = tuple(
            entry
            for (key, where), (entry, _) in view.items()
            if where == region and key in _PATH_KEYS
        )
        self.enis = _identified(evidence.rows(ENIS, region), "NetworkInterfaceId")
        self.inventory = _inventory(self.data(view, INSTANCES), "InstanceId")
        self.instances = _identified(records(self.data(view, EC2_INSTANCES)), "InstanceId")
        self.eips = _inventory(self.data(view, ADDRESSES), "AllocationId")
        self.open_groups = {rule["GroupId"] for _, rule, _ in _open_rules(evidence, region)}
        self.has_public_signal = False

    def data(self, view, key):
        saved = view.get((key, self.region))
        return saved[0].data if saved and saved[0].status is CollectionStatus.collected else None

    def rows(self, *, entries_only, detailed_balancers=()):
        region = self.region
        resources = defaultdict(list)
        eips_by_ip, eips_by_eni = defaultdict(list), defaultdict(list)
        for identifier, row in sorted((self.eips or {}).items()):
            if address := text(row.get("PublicIp")):
                eips_by_ip[address].append(identifier)
            if eni := text(row.get("NetworkInterfaceId")):
                eips_by_eni[eni].append(row)
        self.has_public_signal = bool(eips_by_eni)
        for identifier, eni in sorted((self.enis or {}).items()):
            ips, uncertain = _public_addresses(eni, self.evidence, region)
            self.has_public_signal |= bool(ips) or uncertain
            interface_type = text(eni.get("InterfaceType"))
            identity, _ = _attribution(eni, region)
            service, resource, _ = identity or ("ec2", identifier, "")
            if service == "elasticloadbalancing" and resource in detailed_balancers:
                continue  # The listener-aware row supersedes an ENI-only signal.
            load_balancer = interface_type in _EDGE_TYPES or service == "elasticloadbalancing"
            nat_gateway = interface_type in NAT_GATEWAY_INTERFACE_TYPES or (
                service == "ec2" and resource.startswith("nat-")
            )
            kind = (
                "data"
                if service in _DATA_SERVICES
                else "edge"
                if load_balancer or nat_gateway
                else "compute"
            )
            attached_eips = eips_by_eni.get(identifier, ())
            ips.update(
                text(row.get("PublicIp")) for row in attached_eips if text(row.get("PublicIp"))
            )
            eips = tuple(
                sorted({allocation for address in ips for allocation in eips_by_ip[address]})
            )
            broad = any(
                group.get("GroupId") in self.open_groups
                for group in records(eni.get("Groups")) or ()
            )
            if not (ips or (broad and not entries_only)):
                continue
            refs = {(ENIS, region)}
            if eips:
                refs.add((ADDRESSES, region))
            if broad:
                refs.add((GROUPS, region))
            if eni.get("Ipv6Addresses") or eni.get("Ipv6Address"):
                refs.add((SUBNETS, region))
            # A load balancer's ENI alone cannot prove exposure without its listener.
            result = {} if load_balancer else network_path(self.entries, "internet", identifier)
            refs.update((ref["key"], ref["region"]) for ref in result.get("evidence_keys", ()))
            resources[kind, resource].append(
                dict(
                    interface=identifier,
                    vpc=text(eni.get("VpcId")),
                    subnet=text(eni.get("SubnetId")),
                    addresses=tuple(sorted(ips)),
                    elastic_ips=eips,
                    verdict=result.get("verdict") or "not_evaluated",
                    refs=tuple(sorted(refs)),
                    allowed=result["allowed"] if result.get("verdict") == "reachable" else (),
                    decisions=tuple(result["paths"][0]["decisions"]) if result.get("paths") else (),
                )
            )
        # Full EC2 rows may show a public instance even when the interface is missing.
        for source, instances in ((EC2_INSTANCES, self.instances), (INSTANCES, self.inventory)):
            for identifier, instance in sorted((instances or {}).items()):
                address = ip(instance.get("PublicIpAddress"))
                if (
                    address is not None
                    and address.version == 4
                    and not any(
                        str(address) in detail["addresses"]
                        for detail in resources["compute", identifier]
                    )
                ):
                    resources["compute", identifier].append(
                        dict(
                            interface="",
                            vpc=text(instance.get("VpcId")),
                            subnet=text(instance.get("SubnetId")),
                            addresses=(str(address),),
                            elastic_ips=tuple(eips_by_ip[str(address)]),
                            verdict="not_evaluated",
                            refs=((source, region), (ADDRESSES, region))
                            if eips_by_ip[str(address)]
                            else ((source, region),),
                            allowed=(),
                            decisions=(),
                        )
                    )
        for (kind, resource), details in resources.items():
            if not details:
                continue
            allowed = {}
            for detail in details:
                by_protocol = {rule["protocol"]: rule["ports"] for rule in detail["allowed"]}
                detail["admin_ports"] = _watched_ports(by_protocol, ADMIN_PORTS)
                detail["data_ports"] = _watched_ports(by_protocol, DATA_PORTS)
                for protocol, ranges in by_protocol.items():
                    allowed[protocol] = union(allowed.get(protocol, ()), ranges)
            vpcs = {detail["vpc"] for detail in details}
            yield observation(
                "resource",
                region,
                next(iter(vpcs)) if len(vpcs) == 1 else "",
                (ref for detail in details for ref in detail["refs"]),
                resource=resource,
                resource_kind=kind,
                interfaces=details,
                exposure="effective" if allowed else "apparent",
                allowed=dict(sorted(allowed.items())),
                admin_ports=_watched_ports(allowed, ADMIN_PORTS),
                data_ports=_watched_ports(allowed, DATA_PORTS),
            )

    def absence_refs(self):
        if self.has_public_signal or self.enis is None or self.inventory or self.instances:
            return ()
        source = (
            INSTANCES if self.inventory == {} else EC2_INSTANCES if self.instances == {} else None
        )
        return ((ENIS, self.region), (source, self.region)) if source else ()


def exposure_fact(name, view, *, regions=None, region_filter=None):
    if name == storage.FACT:
        return storage.public_storage(view, regions=regions, region_filter=region_filter)
    if name == apis.FACT:
        return apis.unauthenticated_apis(view, regions=regions, region_filter=region_filter)
    if name == managed.MANAGED:
        return managed.managed_services(
            view,
            regions=regions,
            region_filter=region_filter,
            priority_ports=(*ADMIN_PORTS, *DATA_PORTS),
        )
    if name == managed.POLICY:
        return managed.opened_by_policy(view, regions=regions, region_filter=region_filter)
    if name == edge.FACT:
        return edge.edge_and_protection(view, regions=regions, region_filter=region_filter)
    if name == certificates.FACT:
        return certificates.certificates(view, regions=regions, region_filter=region_filter)
    if name == egress.FACT:
        return egress.internet_egress(view, regions=regions, region_filter=region_filter)
    if name == dns.FACT:
        return dns.orphaned_dns(view, regions=regions, region_filter=region_filter)
    scope = sorted(
        set(regions)
        if regions is not None
        else {region for _, region in view if region != "global"}
    )
    if region_filter is not None:
        scope = [region for region in scope if region == region_filter]
    keys = tuple(key for key in SOURCE_KEYS[name] if key not in edge.GLOBAL_KEYS)
    evidence = Evidence(
        entry for (key, region), (entry, _) in view.items() if key in keys and region in scope
    )
    rows, coverage, absence = [], [], []
    for region in scope:
        regional = None
        if name == ITEM_FACTS["2.2"]:
            rows.extend(_group_rows(evidence, region))
        elif name == ITEM_FACTS["2.3"]:
            rows.extend(_subnet_rows(evidence, region))
        elif name == ITEM_FACTS["2.11"]:
            rows.extend(balancers.tls_rows(view, region))
            rows.extend(edge.api_domain_tls_rows(view, region))
        else:
            regional = _ExposureRegion(view, evidence, region)
            listener_aware = name in (ITEM_FACTS["2.1"], ITEM_FACTS["2.4"])
            entries_only = name == ITEM_FACTS["2.1"]
            rows.extend(
                regional.rows(
                    entries_only=entries_only,
                    detailed_balancers=balancers.identified_balancers(view, region)
                    if listener_aware
                    else (),
                )
            )
            if listener_aware:
                for row in balancers.exposure_rows(
                    view, evidence, region, regional.enis, targets=not entries_only
                ):
                    values = row["values"]
                    values["admin_ports"] = _watched_ports(values["allowed"], ADMIN_PORTS)
                    values["data_ports"] = _watched_ports(values["allowed"], DATA_PORTS)
                    rows.append(row)
            if entries_only:
                url_gaps = []
                rows.extend(apis.entry_points(view, region, url_gaps))
                coverage.extend(
                    observation("coverage", region, "", ((apis.URLS, region),), unknown=(gap,))
                    for gap in sorted(set(url_gaps))
                )
            absence.append(regional.absence_refs())
        # EC2 instance details are optional if the instance inventory is readable.
        unknown = []
        refs = []
        for key in keys:
            if key == EC2_INSTANCES:
                continue
            if (key, region) in view:
                refs.append((key, region))
            if key == INSTANCES:
                present = regional.inventory is not None or regional.instances is not None
            elif key == ADDRESSES:
                present = regional.eips is not None
            elif key in balancers.BALANCER_KEYS:
                present = balancers.listings(view, region, key) is not None
            elif key in (*apis.SOURCE_KEYS, *edge.TLS_REGIONAL_KEYS):
                present = apis.listing(view, region, key) is not None
            else:
                present = evidence.rows(key, region) is not None
            if not present:
                unknown.append(key)
        coverage.append(observation("coverage", region, "", refs, unknown=tuple(unknown)))
    if region_filter in (None, "global") and edge.CF in SOURCE_KEYS[name]:
        rows.extend(
            edge.cloudfront_entry_points(view)
            if name == ITEM_FACTS["2.1"]
            else edge.cloudfront_tls_rows(view)
        )
        if apis.listing(view, "global", edge.CF) is None:
            coverage.append(edge._coverage(view, edge.CF, "global"))
    if name in (ITEM_FACTS["2.1"], ITEM_FACTS["2.4"], ITEM_FACTS["2.5"]):
        rows.sort(key=_priority)
    counts = Counter(row["values"].get("exposure", row["kind"]) for row in rows)
    if name == ITEM_FACTS["2.11"]:
        counts.update(row["values"]["status"] for row in rows if "status" in row["values"])
    counts.update(row["kind"] for row in rows if "exposure" in row["values"])
    proposal = (
        name == ITEM_FACTS["2.5"]
        and regions is not None
        and region_filter is None
        and bool(absence)
        and all(absence)
    )
    return dict(
        rows=rows,
        counts=dict(counts),
        coverage=coverage,
        admin_ports=ADMIN_PORTS,
        data_ports=DATA_PORTS,
        not_applicable={"evidence_keys": tuple(ref for refs in absence for ref in refs)}
        if proposal
        else None,
    )
