"""Item 6.11: access indicators from linked EC2 inventory and regional metadata."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import partial

from drystone.audit.instance_access_archive import (
    DESCRIBE_KEYS,
    INSTANCE_INFO,
    KEY_PAIRS,
    MANAGED,
    PING_STATES,
    identifier,
    instance_id,
    key_name,
)
from drystone.facts.instance_metadata import Limit, _instance_rows, _read
from drystone.facts.tables import Origin
from drystone.facts.workload_inventory import EC2_KEY

FACT = "drystone.facts.instance_access:instance_access"
OLD_KEY_DAYS = 90  # A review lead at >=90 elapsed days; not a policy verdict.


@dataclass(frozen=True)
class Instance:
    resource: str
    key: str | None
    key_known: bool
    ssm: bool | None
    ping: str | None
    origins: tuple[Origin, ...]

    @property
    def indicator(self):
        if self.ssm is None or not self.key_known:
            return "unknown"
        if self.ssm:
            return "both" if self.key else "ssm_only"
        return "key_only" if self.key else "neither"


@dataclass(frozen=True)
class KeyPair:
    name: str
    created: datetime | None
    days: int | None
    referenced: bool | None
    origins: tuple[Origin, ...]

    @property
    def old(self):
        return self.days is not None and self.days >= OLD_KEY_DAYS


@dataclass(frozen=True)
class Access:
    instances: tuple[Instance, ...]
    keys: tuple[KeyPair, ...]
    limits: tuple[Limit, ...]
    empty_instances: tuple[Origin, ...]
    empty_keys: tuple[Origin, ...]
    not_applicable: bool


def _index(rows, *, operation):
    if not isinstance(rows, (list, tuple)):
        return None
    field = identifier(operation)
    validate = instance_id if operation == INSTANCE_INFO else key_name
    found = {}
    for row in rows:
        if not isinstance(row, Mapping) or not validate(value := row.get(field)) or value in found:
            return None
        found[value] = row
    return found


def _regional(source, key, region, operation, service):
    rows, origin, status = _read(source, key, region, partial(_index, operation=operation))
    if rows is not None and f"{service}:{operation}" not in source.entry.api_calls:
        return None, origin, "malformed"
    return rows, origin, status


def _key_reference(row, tracks_key_names):
    if row.get("KeyNameMalformed") is True:
        return None, False
    if "KeyName" in row:
        name = row["KeyName"]
        return (name, True) if key_name(name) else (None, False)
    return None, tracks_key_names


def _ssm_status(nodes, resource, instance):
    if nodes is None or not instance_id(resource):
        return None, None
    if resource in nodes:
        ping = nodes[resource].get("PingStatus")
        return True, ping if ping in PING_STATES else None
    # DescribeInstanceInformation excludes stopped/terminated nodes. Also avoid
    # inferring a negative when EC2 did not report a stable, running state.
    state = instance.get("State")
    return (False if isinstance(state, Mapping) and state.get("Name") == "running" else None), None


def _age(row, captured_at):
    value = row.get("CreateTime")
    if isinstance(value, str):
        try:
            created = datetime.fromisoformat(value)
            if created.utcoffset() is not None and created <= captured_at:
                return created, (captured_at - created).days
        except (ValueError, OverflowError):
            pass
    return None, None


def instance_access(inventory, managed, key_pairs, *, regions, resources=None):
    inventory_sources = {source.region: source for source in inventory.regions}
    managed_sources = {source.region: source for source in managed}
    key_sources = {source.region: source for source in key_pairs}
    instances, keys, limits, empty_instances, empty_keys = [], [], [], [], []
    inventory_mismatch = False
    for region in regions:
        ec2, ec2_origin, ec2_status = _read(
            inventory_sources.get(region),
            EC2_KEY,
            region,
            _instance_rows,
            snapshot=inventory.snapshot,
        )
        nodes, node_origin, node_status = _regional(
            managed_sources.get(region), MANAGED, region, INSTANCE_INFO, "ssm"
        )
        pairs, pair_origin, pair_status = _regional(
            key_sources.get(region), KEY_PAIRS, region, DESCRIBE_KEYS, "ec2"
        )
        for kind, status, origin in (
            ("inventory_unavailable", ec2_status, ec2_origin),
            ("ssm_unavailable", node_status, node_origin),
            ("keys_unavailable", pair_status, pair_origin),
        ):
            if status:
                limits.append(Limit(kind, region, origin, status))
        if ec2 == {}:
            empty_instances.append(ec2_origin)
        if pairs == {}:
            empty_keys.append(pair_origin)
        references = {
            resource: _key_reference(row, inventory.tracks_instance_key_names)
            for resource, row in (ec2 or {}).items()
        }
        seen_names = {name for name, known in references.values() if known and name is not None}
        incomplete = any(not known for _, known in references.values())
        if incomplete:
            limits.append(Limit("key_names_incomplete", region, ec2_origin))
        # SSM is collected separately and may see an instance launched after inventory.
        mismatch = ec2 is not None and bool((nodes or {}).keys() - ec2.keys())
        if mismatch:
            limits.append(Limit("inventory_mismatch", region, node_origin))
            inventory_mismatch = True
        ssm_incomplete = False
        for resource, row in sorted((ec2 or {}).items()):
            ssm, ping = _ssm_status(nodes, resource, row)
            ssm_incomplete |= nodes is not None and (ssm is None or (ssm and ping is None))
            if resources is None or resource in resources:
                name, known = references[resource]
                origins = (ec2_origin,) if node_origin is None else (ec2_origin, node_origin)
                instances.append(Instance(resource, name, known, ssm, ping, origins))
        if ssm_incomplete:
            limits.append(Limit("ssm_incomplete", region, node_origin))
        unknown_age = False
        for name, row in sorted((pairs or {}).items()):
            created, days = _age(row, key_sources[region].entry.collected_at)
            unknown_age |= days is None
            if resources is None or name in resources:
                referenced = (
                    True
                    if name in seen_names
                    else None
                    if ec2 is None or incomplete or mismatch
                    else False
                )
                origins = (pair_origin,) if ec2_origin is None else (pair_origin, ec2_origin)
                keys.append(KeyPair(name, created, days, referenced, origins))
        if unknown_age:
            limits.append(Limit("age_unknown", region, pair_origin))
    return Access(
        tuple(instances),
        tuple(keys),
        tuple(limits),
        tuple(empty_instances),
        tuple(empty_keys),
        bool(regions) and len(empty_instances) == len(regions) and not inventory_mismatch,
    )
