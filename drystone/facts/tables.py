"""Compact evidence tables for inventory facts."""

from dataclasses import dataclass

from drystone.core.evidence import CollectionStatus
from drystone.facts.inventory import collected_inventory_region_entries, propose_inventory


@dataclass(frozen=True)
class Origin:
    snapshot: str
    key: str
    region: str


@dataclass(frozen=True)
class TableRow:
    cells: tuple[str, ...]
    origins: tuple[Origin, ...]
    status: str


@dataclass(frozen=True)
class EvidenceTable:
    item_id: str
    title: str
    columns: tuple[str, ...]
    rows: tuple[TableRow, ...]
    notes: tuple[str, ...]


def _proposal(view, scope):
    entries = [value[0] for value in view.values()]
    enabled = collected_inventory_region_entries(entries)[0]
    regional = [e for e in entries if e.key.startswith("inventory/") and e.region != "global"]
    global_entries = [
        e
        for e in entries
        if e.key.startswith("inventory/") and e.region == "global" and e.key != "inventory/regions"
    ]
    proposal = propose_inventory(enabled, regional, global_entries)
    in_scope = set(scope or proposal.enabled_regions)
    out = sorted(set(proposal.enabled_regions) - in_scope)
    empty = sorted(set(proposal.empty_regions) & in_scope)
    notes = []
    if empty:
        notes.append(f"{len(empty)} regions collected, none found: {', '.join(empty)}")
    if out:
        resource_regions = [
            r
            for r in out
            if any(
                v is None or v > 0 for v in proposal.non_default_regional_counts.get(r, {}).values()
            )
        ]
        note = f"{len(out)} regions outside the confirmed scope: {', '.join(out)}"
        if resource_regions:
            note += f" (resources in: {', '.join(resource_regions)})"
        notes.append(note)
    return entries, regional, proposal, in_scope, tuple(notes)


def _status(region, regional, proposal):
    if any(e.region == region and e.status is not CollectionStatus.collected for e in regional):
        return next(
            e.status.value
            for e in regional
            if e.region == region and e.status is not CollectionStatus.collected
        )
    return "collected" if region in proposal.active_regions else "not_collected"


def _origins(view, region):
    return tuple(
        Origin(s, e.key, e.region)
        for (k, r), (e, s) in view.items()
        if (r == "global" and k == "inventory/regions") or r == region
    )


def region_status_table(view, scope):
    entries, regional, proposal, in_scope, notes = _proposal(view, scope)
    rows = []
    for region in proposal.enabled_regions:
        if region not in in_scope or region in proposal.empty_regions:
            continue
        state = _status(region, regional, proposal)
        counts = proposal.non_default_regional_counts.get(region, {})
        text = (
            ", ".join(
                f"{k.removeprefix('inventory/').removeprefix('ec2_')} "
                f"{v if v is not None else 'unknown'}"
                for k, v in sorted(counts.items())
                if v is None or v > 0
            )
            or "—"
        )
        rows.append(TableRow((region, state, text), _origins(view, region), state))
    return EvidenceTable(
        "1.3", "Region status", ("Region", "Status", "Resources"), tuple(rows), notes
    )


def region_resource_matrix(view, scope):
    entries, regional, proposal, in_scope, notes = _proposal(view, scope)
    regions = [r for r in proposal.enabled_regions if r in in_scope]
    counts = proposal.non_default_regional_counts
    regions = [
        r
        for r in regions
        if (
            _status(r, regional, proposal) != "collected"
            or any(v is None or v > 0 for v in counts.get(r, {}).values())
        )
    ]
    keys = sorted(
        {
            key
            for r in regions
            for key, value in counts.get(r, {}).items()
            if value is None or value > 0
        }
    )
    columns = ("Region", "Status", *(key.removeprefix("inventory/") for key in keys))
    rows = []
    for region in regions:
        if region in proposal.empty_regions:
            continue
        values = counts.get(region, {})
        cells = (
            region,
            _status(region, regional, proposal),
            *("unknown" if values.get(k) is None else str(values.get(k, 0)) for k in keys),
        )
        rows.append(TableRow(cells, _origins(view, region), cells[1]))
    if proposal.global_counts:
        counts_text = ", ".join(
            f"{key.removeprefix('inventory/')} {'unknown' if value is None else value}"
            for key, value in sorted(proposal.global_counts.items())
        )
        notes = (*notes, f"Global: {counts_text}")
    return EvidenceTable("1.4", "Region by resource type", columns, tuple(rows), notes)


def network_inventory_tables(view, scope):
    from drystone.facts.network import build_network_map

    entries = [entry for entry, _ in view.values() if entry.key.startswith("ec2/")]
    network = build_network_map(entries)["regions"]
    in_scope = set(scope or network)
    out = sorted(set(network) - in_scope)
    default_only = []
    region_rows = []
    vpc_rows = []

    def region_origins(region):
        return tuple(
            Origin(snapshot, entry.key, entry.region)
            for (key, reg), (entry, snapshot) in view.items()
            if reg == region and key.startswith("ec2/")
        )

    columns_a = (
        "Region",
        "Status",
        "VPCs",
        "Public subnets",
        "Private subnets",
        "Isolated subnets",
        "Other subnets",
        "Route tables",
        "IGW",
        "NAT",
        "Peerings",
        "TGW attachments",
        "Endpoints",
    )
    columns_b = (
        "Region",
        "VPC",
        "CIDR",
        "Public",
        "Private",
        "Isolated",
        "IGW",
        "NAT",
        "Peerings",
        "TGW",
        "Endpoints",
    )
    for region, info in sorted(network.items()):
        if region not in in_scope:
            continue
        evidence = {entry.key: entry for entry in entries if entry.region == region}
        own = {vid: v for vid, v in (info["vpcs"] or {}).items() if v.get("is_default") is not True}
        noncollected = [e for e in evidence.values() if e.status is not CollectionStatus.collected]
        status = noncollected[0].status.value if noncollected else "collected"
        if not own and not noncollected:
            if info["vpcs"] and any(v.get("is_default") is True for v in info["vpcs"].values()):
                default_only.append(region)
            continue

        def count(key, evidence=evidence):
            e = evidence.get(f"ec2/{key}")
            return (
                None
                if e is None or e.status is not CollectionStatus.collected
                else len(e.data or [])
            )

        cells = [
            region,
            status,
            str(len(own))
            if evidence.get("ec2/vpcs")
            and evidence["ec2/vpcs"].status is CollectionStatus.collected
            else "unknown",
        ]
        categories = {"public": 0, "private_with_egress": 0, "isolated": 0, "other": 0}
        subnet_unknown = False
        for vpc in own.values():
            if vpc["subnets"] is None:
                subnet_unknown = True
            else:
                for subnet in vpc["subnets"]:
                    cls = subnet["classification"]
                    categories[
                        {
                            "public": "public",
                            "private_with_egress": "private_with_egress",
                            "isolated": "isolated",
                        }.get(cls, "other")
                    ] += 1
        cells.extend(
            "unknown" if subnet_unknown else str(categories[k])
            for k in ("public", "private_with_egress", "isolated", "other")
        )
        own_ids = set(own)
        for key, belongs in (
            ("route_tables", lambda record, ids=own_ids: record.get("VpcId") in ids),
            (
                "internet_gateways",
                lambda record, ids=own_ids: any(
                    a.get("VpcId") in ids for a in record.get("Attachments", [])
                ),
            ),
            ("nat_gateways", lambda record, ids=own_ids: record.get("VpcId") in ids),
        ):
            evidence_entry = evidence.get(f"ec2/{key}")
            value = (
                None
                if evidence_entry is None or evidence_entry.status is not CollectionStatus.collected
                else sum(belongs(record) for record in evidence_entry.data)
            )
            cells.append("unknown" if value is None else str(value))
        peerings = [v["connections"]["peerings"] for v in own.values()]
        tgw = [v["connections"]["transit_gateway_attachments"] for v in own.values()]
        endpoints = [v["connections"]["endpoints_by_service"] for v in own.values()]
        cells.extend(
            (
                "unknown"
                if any(x is None for x in peerings)
                else str(len({p["peering_id"] for ps in peerings for p in ps})),
                "unknown" if any(x is None for x in tgw) else str(sum(len(x) for x in tgw)),
                "unknown"
                if any(x is None for x in endpoints)
                else str(sum(len(items) for services in endpoints for items in services.values())),
            )
        )
        region_rows.append(TableRow(tuple(cells), region_origins(region), status))
        for vid, vpc in sorted(own.items()):
            subs = vpc["subnets"]
            vals = (
                ["unknown"] * 3
                if subs is None
                else [
                    str(sum(s["classification"] == k for s in subs))
                    for k in ("public", "private_with_egress", "isolated")
                ]
            )
            igw_entry = evidence.get("ec2/internet_gateways")
            igw = (
                "unknown"
                if igw_entry is None or igw_entry.status is not CollectionStatus.collected
                else "yes"
                if any(
                    a.get("VpcId") == vid for g in igw_entry.data for a in g.get("Attachments", [])
                )
                else "no"
            )
            connections = vpc["connections"]
            nat_entry = evidence.get("ec2/nat_gateways")
            nat = (
                "unknown"
                if nat_entry is None or nat_entry.status is not CollectionStatus.collected
                else str(sum(g.get("VpcId") == vid for g in nat_entry.data))
            )
            peers = connections["peerings"]
            peer_count = "unknown" if peers is None else str(len(peers))
            attachments = connections["transit_gateway_attachments"]
            tgw_count = "unknown" if attachments is None else str(len(attachments))
            endpoint_map = connections["endpoints_by_service"]
            endpoint_count = (
                "unknown"
                if endpoint_map is None
                else str(sum(len(items) for items in endpoint_map.values()))
            )
            vpc_rows.append(
                TableRow(
                    (
                        region,
                        vid,
                        ", ".join(vpc["cidr_blocks"]),
                        *vals,
                        igw,
                        nat,
                        peer_count,
                        tgw_count,
                        endpoint_count,
                    ),
                    region_origins(region),
                    status,
                )
            )
    notes = []
    if default_only:
        notes.append(
            f"{len(default_only)} regions with only the default VPC: {', '.join(default_only)}"
        )
    if out:
        notes.append(f"{len(out)} regions outside the confirmed scope: {', '.join(out)}")
    notes.append(
        "Inventory only; segmentation and effective exposure are reviewed in later phases."
    )
    return (
        EvidenceTable("1.5", "Network by region", columns_a, tuple(region_rows), tuple(notes)),
        EvidenceTable("1.5", "Network by VPC", columns_b, tuple(vpc_rows), ()),
    )


def security_service_matrix(view, scope):
    from drystone.facts.security_services import summarize_security_services

    prefixes = (
        "guardduty/",
        "securityhub/",
        "config/",
        "inspector2/",
        "macie2/",
        "cloudtrail/",
        "accessanalyzer/",
    )
    entries = [entry for entry, _ in view.values() if entry.key.startswith(prefixes)]
    summaries = summarize_security_services(entries)
    in_scope = set(scope or summaries)
    out = sorted(set(summaries) - in_scope)
    columns = (
        "Region",
        "GuardDuty",
        "Security Hub",
        "Config",
        "Inspector",
        "Macie",
        "CloudTrail",
        "Access Analyzer",
    )
    rows = []
    fields = (
        "guardduty",
        "securityhub",
        "config",
        "inspector",
        "macie",
        "cloudtrail",
        "access_analyzer",
    )
    prefixes_by_service = (
        "guardduty/",
        "securityhub/",
        "config/",
        "inspector2/",
        "macie2/",
        "cloudtrail/",
        "accessanalyzer/",
    )
    for region in sorted(set(summaries) & in_scope):
        summary = summaries[region]
        values = []
        for service in fields:
            result = summary[service]
            raw = result.get("status")
            if service == "cloudtrail":
                raw = result.get("covered")
            elif service == "access_analyzer":
                raw = result.get("exists")
            values.append(
                "unknown"
                if raw is None or raw == "unknown"
                else "on"
                if raw in ("enabled", True)
                else "off"
            )
        status = "not_collected" if "unknown" in values else "collected"
        origins = tuple(
            Origin(snapshot, entry.key, entry.region)
            for (key, reg), (entry, snapshot) in view.items()
            if reg == region and key.startswith(prefixes_by_service)
        )
        rows.append(TableRow((region, *values), origins, status))
    notes = (f"{len(out)} regions outside the confirmed scope: {', '.join(out)}",) if out else ()
    return EvidenceTable("1.6", "Security services by region", columns, tuple(rows), notes)


def coverage_gap_table(view, scope):
    from drystone.project.coverage import summarize_coverage

    summary = summarize_coverage(view)
    in_scope = set(scope or ())
    lines = []
    outside = set()
    for line in summary.lines:
        if line.region != "global" and scope and line.region not in in_scope:
            outside.add(line.region)
            continue
        lines.append(line)
    rows = tuple(
        TableRow(
            (
                line.key,
                line.region,
                line.status.value,
                (line.error_code or "collection gap")[:48],
                ", ".join(line.affected_points) or "—",
            ),
            (Origin(line.source_snapshot, line.key, line.region),),
            line.status.value,
        )
        for line in lines
    )
    notes = []
    if outside:
        names = ", ".join(sorted(outside))
        notes.append(f"{len(outside)} gaps in regions outside the confirmed scope: {names}")
    if not rows:
        notes.append("No coverage gaps in the current view.")
    return EvidenceTable(
        "1.7",
        "Coverage gaps",
        ("Evidence", "Region", "Status", "Error", "Affects"),
        rows,
        tuple(notes),
    )


def tables_for_point(item_id, view, scope):
    builders = {
        "1.3": ("Region status", lambda: (region_status_table(view, scope),)),
        "1.4": ("Region by resource type", lambda: (region_resource_matrix(view, scope),)),
        "1.9": ("Region by resource type", lambda: (region_resource_matrix(view, scope),)),
        "1.5": ("Network by region", lambda: network_inventory_tables(view, scope)),
        "1.6": ("Security services by region", lambda: (security_service_matrix(view, scope),)),
        "1.7": ("Coverage gaps", lambda: (coverage_gap_table(view, scope),)),
    }
    if item_id not in builders:
        return ()
    title, builder = builders[item_id]
    try:
        return builder()
    except (ValueError, IndexError, KeyError) as exc:
        reason = str(exc).splitlines()[0][:120] or type(exc).__name__
        return (EvidenceTable(item_id, title, (), (), (f"unknown: {reason}",)),)


def _clean(text: str) -> str:
    from drystone.ai.safety import mask_credentials
    from drystone.brand import sanitize_text

    return mask_credentials(sanitize_text(text))[0].replace("\n", " ")


def _sources(table):
    grouped = {}
    for row in table.rows:
        for origin in row.origins:
            grouped.setdefault((origin.snapshot, origin.key), set()).add(origin.region)
    return (
        "Sources: "
        + "; ".join(
            f"{snapshot}/{key}@{', '.join(sorted(regions))}"
            for (snapshot, key), regions in sorted(grouped.items())
        )
        if grouped
        else None
    )


def render_markdown(table):
    lines = [f"**{_clean(table.title)}**"]
    if table.columns:
        lines.extend(
            (
                "| " + " | ".join(_clean(c).replace("|", "\\|") for c in table.columns) + " |",
                "|" + "|".join("---" for _ in table.columns) + "|",
            )
        )
        lines.extend(
            "| " + " | ".join(_clean(c).replace("|", "\\|") for c in row.cells) + " |"
            for row in table.rows
        )
    lines.extend(f"- {_clean(note)}" for note in table.notes)
    sources = _sources(table)
    if sources:
        lines.append(_clean(sources))
    return "\n".join(lines)


def render_text(table):
    lines = [_clean(table.title)]
    if table.columns:
        rows = [table.columns, *(row.cells for row in table.rows)]
        clean_rows = [tuple(_clean(cell) for cell in row) for row in rows]
        widths = [max(len(row[i]) for row in clean_rows) for i in range(len(table.columns))]
        lines.extend(
            "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in clean_rows
        )
    lines.extend(f"· {_clean(note)}" for note in table.notes)
    if table.item_id == "1.4":
        lines.append(
            "Resource counts in this table exclude AWS-created default network resources, "
            "including the main route table and default security group."
        )
    elif table.item_id == "1.5" and table.title == "Network by region":
        lines.append(
            "Network counts include route tables and security groups created by default where "
            "listed; VPC rows describe non-default VPCs in the confirmed scope."
        )
    sources = _sources(table)
    if sources:
        lines.append(_clean(sources))
    return "\n".join(lines)
