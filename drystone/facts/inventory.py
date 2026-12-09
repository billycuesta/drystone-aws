"""Pure proposal of active regions from inventory evidence entries.

Inventory entries contain ``count`` and ``resources`` (AWS-shaped minimal
identifiers and default flags). Unknown resource types are treated as active
rather than assumed to be AWS-created defaults.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from drystone.core.evidence import CollectionStatus, EvidenceEntry


@dataclass(frozen=True)
class InventoryProposal:
    """Sorted region groups and counts; ``None`` means collection failed."""

    enabled_regions: tuple[str, ...]
    not_enabled_regions: tuple[str, ...]
    active_regions: tuple[str, ...]
    empty_regions: tuple[str, ...]
    incomplete_regions: tuple[str, ...]
    regional_counts: dict[str, dict[str, int | None]]
    global_counts: dict[str, int | None]
    non_default_regional_counts: dict[str, dict[str, int | None]] = field(default_factory=dict)


def collected_inventory_region_entries(
    entries: Iterable[EvidenceEntry],
) -> tuple[EvidenceEntry, ...]:
    """Return inventory/regions entries only when collection succeeded."""
    return tuple(
        entry
        for entry in entries
        if entry.key == "inventory/regions" and entry.status is CollectionStatus.collected
    )


def _inventory(entry: EvidenceEntry) -> tuple[int | None, tuple[Mapping[str, Any], ...]]:
    if entry.status is not CollectionStatus.collected:
        return None, ()
    data = entry.data
    if not isinstance(data, Mapping):
        raise ValueError(f"inventory {entry.key} must contain count and resources")
    count = data.get("count")
    resources = data.get("resources", ())
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise ValueError(f"inventory {entry.key} has invalid count")
    if not isinstance(resources, (list, tuple)) or any(
        not isinstance(item, Mapping) for item in resources
    ):
        raise ValueError(f"inventory {entry.key} has invalid resources")
    if "resources" in data and count != len(resources):
        raise ValueError(f"inventory {entry.key} count disagrees with resources")
    return count, tuple(resources)


def _is_default(key: str, resource: Mapping[str, Any], default_vpcs: set[str]) -> bool:
    vpc_id = resource.get("VpcId")
    if key == "inventory/ec2_vpcs":
        return resource.get("IsDefault") is True
    if key == "inventory/ec2_subnets":
        return vpc_id in default_vpcs and resource.get("DefaultForAz") is True
    if key == "inventory/ec2_security_groups":
        return resource.get("GroupName") == "default"
    if key == "inventory/ec2_network_acls":
        return resource.get("IsDefault") is True
    if key == "inventory/ec2_route_tables":
        return any(
            isinstance(association, Mapping) and association.get("Main") is True
            for association in resource.get("Associations", ())
        )
    if key == "inventory/ec2_internet_gateways":
        return bool(resource.get("Attachments")) and all(
            isinstance(attachment, Mapping) and attachment.get("VpcId") in default_vpcs
            for attachment in resource["Attachments"]
        )
    return False


def propose_inventory(
    enabled_entry: EvidenceEntry,
    regional_entries: Iterable[EvidenceEntry],
    global_entries: Iterable[EvidenceEntry],
) -> InventoryProposal:
    """Propose active regions, preserving unknown counts and incomplete coverage.

    Only enabled regions enter the regional proposal. A resource is ignored
    only if its AWS identifier/flags establish that it is a network default.
    Global resources have counts but cannot activate a particular region.
    """
    if (
        enabled_entry.key != "inventory/regions"
        or enabled_entry.status is not CollectionStatus.collected
    ):
        raise ValueError("enabled regions evidence is not collected")
    if not isinstance(enabled_entry.data, (list, tuple)):
        raise ValueError("enabled regions evidence must be a list")
    enabled: set[str] = set()
    not_enabled: set[str] = set()
    for region in enabled_entry.data:
        if not isinstance(region, Mapping) or not isinstance(region.get("RegionName"), str):
            raise ValueError("enabled regions evidence has an invalid region")
        name = region["RegionName"]
        status = region.get("OptInStatus")
        if status in ("opt-in-not-required", "opted-in"):
            enabled.add(name)
        elif status == "not-opted-in":
            not_enabled.add(name)
        else:
            raise ValueError(f"enabled regions evidence has unknown opt-in status: {status!r}")
    if enabled & not_enabled:
        raise ValueError("enabled regions evidence contains conflicting statuses")

    counts: dict[str, dict[str, int | None]] = {region: {} for region in sorted(enabled)}
    by_region: dict[str, dict[str, tuple[Mapping[str, Any], ...]]] = {
        region: {} for region in sorted(enabled)
    }
    incomplete: set[str] = set()
    for entry in regional_entries:
        if entry.region not in enabled:
            continue
        if entry.key in counts[entry.region]:
            raise ValueError(f"duplicate inventory entry: {entry.key} in {entry.region}")
        count, resources = _inventory(entry)
        counts[entry.region][entry.key] = count
        by_region[entry.region][entry.key] = resources
        if count is None:
            incomplete.add(entry.region)

    active: set[str] = set()
    for region, types in by_region.items():
        vpcs = types.get("inventory/ec2_vpcs", ())
        default_vpcs = {
            vpc["VpcId"]
            for vpc in vpcs
            if vpc.get("IsDefault") is True and isinstance(vpc.get("VpcId"), str)
        }
        for key, resources in types.items():
            if any(not _is_default(key, resource, default_vpcs) for resource in resources):
                active.add(region)
            # A count without identifiers cannot establish that all are defaults.
            if counts[region][key] and not resources:
                active.add(region)

    non_default_counts = {region: {} for region in sorted(enabled)}
    for region, types in by_region.items():
        default_vpcs = {
            vpc["VpcId"]
            for vpc in types.get("inventory/ec2_vpcs", ())
            if vpc.get("IsDefault") is True and isinstance(vpc.get("VpcId"), str)
        }
        for key, count in counts[region].items():
            if count is None:
                non_default_counts[region][key] = None
            else:
                resources = types[key]
                non_default_counts[region][key] = (
                    sum(not _is_default(key, resource, default_vpcs) for resource in resources)
                    if resources
                    else count
                )

    global_counts: dict[str, int | None] = {}
    for entry in global_entries:
        if entry.key in global_counts:
            raise ValueError(f"duplicate global inventory entry: {entry.key}")
        global_counts[entry.key], _ = _inventory(entry)
    return InventoryProposal(
        enabled_regions=tuple(sorted(enabled)),
        not_enabled_regions=tuple(sorted(not_enabled)),
        active_regions=tuple(sorted(active)),
        empty_regions=tuple(sorted(enabled - active - incomplete)),
        incomplete_regions=tuple(sorted(incomplete)),
        regional_counts={region: dict(sorted(values.items())) for region, values in counts.items()},
        non_default_regional_counts={
            region: dict(sorted(values.items())) for region, values in non_default_counts.items()
        },
        global_counts=dict(sorted(global_counts.items())),
    )
