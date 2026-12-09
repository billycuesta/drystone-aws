"""Offline comparisons between Route 53 targets and the audited account's snapshot."""

import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from ipaddress import ip_address

from drystone.audit.route53_archive import ZONES
from drystone.core.evidence import CollectionStatus
from drystone.facts import load_balancer_exposure as balancers
from drystone.facts.edge_protection import CF
from drystone.facts.network_paths.endpoints import ENIS, records, text
from drystone.facts.segmentation_services import BUCKETS, observation

FACT = "drystone.facts.orphaned_dns:orphaned_dns"
ADDRESSES = "inventory/ec2_addresses"
GLOBAL_KEYS = (ZONES, BUCKETS, CF)
SOURCE_KEYS = (*GLOBAL_KEYS, *balancers.BALANCER_KEYS, ADDRESSES, ENIS)
_ZONE_REF = (ZONES, "global")
_S3_WEBSITE = re.compile(r"(.+)\.s3-website[.-][a-z0-9-]+\.amazonaws\.com(?:\.cn)?")
_ELB = re.compile(r".+\.elb(?:\.[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?")
_ELB_REGION = re.compile(
    r"(?:\.([a-z]{2}(?:-[a-z]+)+-\d+)\.elb|\.elb\.([a-z]{2}(?:-[a-z]+)+-\d+))\.amazonaws\.com(?:\.cn)?$"
)


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def _host(value):
    return text(value).lower().rstrip(".")


def _zone_id(value):
    return text(value).removeprefix("/hostedzone/")


def _lb_host(value):
    return _host(value).removeprefix("dualstack.")


def _rows(view, ref, *, inventory=False):
    saved = view.get(ref)
    if not saved or saved[0].status is not CollectionStatus.collected:
        return None
    if not inventory:
        return records(saved[0].data)
    data = saved[0].data
    rows = records(_get(data, "resources"))
    return rows if rows is not None and _get(data, "count") in (None, len(rows)) else None


class _Targets:
    def __init__(self, view, scope):
        self.names = defaultdict(dict)
        self.complete = set()
        self.scope = scope
        listing = [((CF, "global"), "DomainName", _host), ((BUCKETS, "global"), "Name", _host)]
        listing.extend(
            ((key, region), "DNSName", _lb_host)
            for region in scope
            for key in balancers.BALANCER_KEYS
        )
        for ref, field, normalise in listing:
            rows = _rows(view, ref, inventory=ref[0] == BUCKETS)
            if rows is not None and all(normalise(row.get(field)) for row in rows):
                self.complete.add(ref)
            for row in rows or ():
                if value := normalise(row.get(field)):
                    self.names[ref][value] = ref
        self.addresses = defaultdict(set)
        for region in scope:
            eip_ref, eni_ref = (ADDRESSES, region), (ENIS, region)
            for row in _rows(view, eip_ref, inventory=True) or ():
                if address := text(row.get("PublicIp")):
                    self.addresses[address].add(eip_ref)
            for interface in _rows(view, eni_ref) or ():
                for row in (interface, *(records(interface.get("PrivateIpAddresses")) or ())):
                    if address := text(_get(row.get("Association"), "PublicIp")):
                        self.addresses[address].add(eni_ref)

    def compare(self, name, refs):
        if matches := {ref for ref in refs if name in self.names[ref]}:
            return "matched", matches
        return ("candidate" if refs and set(refs) <= self.complete else "not_verifiable"), refs

    def classify(self, target, alias_zone, zone_ids):
        if alias_zone in zone_ids:
            # Listing a zone doesn't prove the target record exists: e.g. its A/AAAA
            # record may be outside the collected types.
            return "not_verifiable", "hosted_zone", ()
        if match := _S3_WEBSITE.fullmatch(target):
            status, refs = self.compare(match[1], ((BUCKETS, "global"),))
            return status, "s3_website", refs
        if target.endswith(".cloudfront.net"):
            status, refs = self.compare(target, ((CF, "global"),))
            return status, "cloudfront", refs
        if _ELB.fullmatch(target):
            match = _ELB_REGION.search(target)
            where = (match[1] or match[2]) if match else None
            if where and where not in self.scope:
                return "not_visible", "load_balancer", ()
            scope = (where,) if where else self.scope
            status, refs = self.compare(
                _lb_host(target),
                tuple((key, region) for region in scope for key in balancers.BALANCER_KEYS),
            )
            return status, "load_balancer", refs
        if target.endswith(".elasticbeanstalk.com"):
            return "not_verifiable", "beanstalk", ()
        try:
            address = ip_address(target)
        except ValueError:
            return "not_visible", "outside_inventory", ()
        if address.version == 4 and address.is_global and not address.is_multicast:
            refs = self.addresses.get(str(address))
            return ("matched" if refs else "not_verifiable"), "public_ipv4", refs or ()
        return "not_visible", "outside_inventory", ()


def _ns_values(row):
    values = records(row.get("ResourceRecords"))
    if values and all(_host(value.get("Value")) for value in values):
        return tuple(sorted({_host(value["Value"]) for value in values}))
    return ()


def orphaned_dns(view, *, regions=None, region_filter=None):
    counts = Counter()
    rows, coverage = [], []
    if region_filter not in (None, "global"):
        return dict(rows=rows, counts={}, coverage=coverage, regions=())
    scope = sorted(
        set(regions)
        if regions is not None
        else {region for _, region in view if region != "global"}
    )
    zones = _rows(view, _ZONE_REF)
    targets = _Targets(view, scope)
    all_zone_ids = {_zone_id(row.get("Id")) for row in zones or ()} - {""}
    zone_records = []
    delegations = defaultdict(set)
    for zone in sorted(zones or (), key=lambda row: (text(row.get("Name")), text(row.get("Id")))):
        identifier, apex = _zone_id(zone.get("Id")), _host(zone.get("Name"))
        private = _get(zone.get("Config"), "PrivateZone")
        data = records(zone.get("Records")) if zone.get("RecordsStatus") == "collected" else None
        if not (identifier and apex and type(private) is bool and data is not None):
            coverage.append(
                observation(
                    "coverage",
                    "global",
                    "",
                    (_ZONE_REF,),
                    unknown=(f"{ZONES}: {identifier or apex or '?'}",),
                )
            )
            continue
        zone_records.append((identifier, apex, private, data))
        for record in data:
            if (
                record.get("Type") == "NS"
                and _host(record.get("Name")) == apex
                and (ns := _ns_values(record))
            ):
                delegations[(apex, private)].add(ns)
    if zones is None:
        coverage.append(observation("coverage", "global", "", (_ZONE_REF,), unknown=(ZONES,)))
    counts["zones"] = len(zones or ())
    for zone, apex, private, data in zone_records:
        for record in data:
            name, kind = _host(record.get("Name")), text(record.get("Type"))
            alias = record.get("AliasTarget")
            alias_zone = _zone_id(_get(alias, "HostedZoneId"))
            refs = ()
            if kind == "NS":
                if name == apex:
                    continue  # Apex name servers are not child delegations.
                values = _ns_values(record)
                status = "matched" if values in delegations[name, private] else "delegation_review"
                target_type = "delegation"
            elif (kind in ("A", "AAAA", "CNAME") and isinstance(alias, Mapping)) or kind == "CNAME":
                values = (
                    (_host(_get(alias, "DNSName")),) if alias is not None else _ns_values(record)
                )
                if len(values) == 1 and values[0]:
                    status, target_type, refs = targets.classify(
                        values[0], alias_zone, all_zone_ids
                    )
                else:
                    status, target_type = "not_verifiable", "unreadable"
            else:
                continue
            if not name or not all(values) or not values:
                status, target_type = "not_verifiable", "unreadable"
            counts[status] += 1
            rows.append(
                observation(
                    "dns_record",
                    "global",
                    "",
                    (_ZONE_REF, *refs),
                    name=name,
                    zone=zone,
                    private=private,
                    type=kind,
                    alias_zone=alias_zone,
                    targets=values,
                    status=status,
                    target_type=target_type,
                )
            )
    rank = {
        key: i
        for i, key in enumerate(
            ("candidate", "delegation_review", "not_verifiable", "not_visible", "matched")
        )
    }
    rows.sort(
        key=lambda row: (
            rank[row["values"]["status"]],
            row["values"]["name"],
            row["values"]["zone"],
            row["values"]["type"],
            row["values"]["targets"],
            row["values"]["alias_zone"],
        )
    )
    return dict(rows=rows, counts=dict(counts), coverage=coverage, regions=("global",))
