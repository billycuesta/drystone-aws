"""Item 6.5: effective EC2 metadata options and saved launch template settings."""

from collections.abc import Mapping
from dataclasses import dataclass

from drystone.facts.tables import Origin
from drystone.facts.workload_inventory import EC2_KEY, TEMPLATES_KEY

FACT = "drystone.facts.instance_metadata:instance_metadata"


@dataclass(frozen=True)
class MetadataRow:
    origin: Origin
    resource: str
    tokens: str | None
    endpoint: str | None
    hop_limit: int | None
    template_name: str | None = None
    version: int | None = None
    roles: tuple[str, ...] = ()

    @property
    def incomplete(self) -> bool:
        return None in (self.tokens, self.endpoint, self.hop_limit)

    @property
    def propose_finding(self) -> bool:
        return (
            self.tokens == "optional"
            and self.endpoint != "disabled"
            and (self.version is None or any(role in self.roles for role in ("default", "latest")))
        )


@dataclass(frozen=True)
class Limit:
    kind: str
    region: str | None
    origin: Origin | None
    status: str | None = None


@dataclass(frozen=True)
class MetadataResult:
    instances: tuple[MetadataRow, ...]
    versions: tuple[MetadataRow, ...]
    limits: tuple[Limit, ...]
    empty_regions: tuple[Origin, ...]
    not_applicable: bool


def _text(row, key):
    value = row.get(key)
    return value if isinstance(value, str) and value else None


def _number(row, key):
    value = row.get(key)
    return value if type(value) is int and value > 0 else None


def _instance_rows(payload):
    if not isinstance(payload, Mapping):
        return None
    rows = payload.get("resources")
    if not isinstance(rows, (list, tuple)) or _count(payload) != len(rows):
        return None
    if any(not isinstance(row, Mapping) or not _text(row, "InstanceId") for row in rows):
        return None
    identified = {row["InstanceId"]: row for row in rows}
    return identified if len(identified) == len(rows) else None


def _count(payload):
    count = payload.get("count")
    return count if type(count) is int else None


def _template_rows(payload):
    if not isinstance(payload, (list, tuple)):
        return None
    templates = {}
    for row in payload:
        if not isinstance(row, Mapping):
            return None
        template_id, name = _text(row, "LaunchTemplateId"), _text(row, "LaunchTemplateName")
        versions = row.get("Versions")
        if not template_id or template_id in templates or not name:
            return None
        if not isinstance(versions, (list, tuple)) or not versions:
            return None
        by_number = {}
        for version in versions:
            if (
                not isinstance(version, Mapping)
                or (number := _number(version, "VersionNumber")) is None
            ):
                return None
            data = version.get("LaunchTemplateData")
            if number in by_number or not isinstance(data, Mapping):
                return None
            by_number[number] = data
        # Never guess from version order or numbers: legacy captures retained neither selector.
        roles = {
            role: number
            for role, field in (
                ("default", "DefaultVersionNumber"),
                ("latest", "LatestVersionNumber"),
            )
            if (number := _number(row, field)) in by_number
        }
        templates[template_id] = (name, by_number, roles)
    return templates


def _metadata(origin, resource, container, **template):
    data = container.get("MetadataOptions")
    if not isinstance(data, Mapping):
        data = {}
    tokens, endpoint = _text(data, "HttpTokens"), _text(data, "HttpEndpoint")
    hop_limit = _number(data, "HttpPutResponseHopLimit")
    return MetadataRow(
        origin,
        resource,
        tokens if tokens in {"optional", "required"} else None,
        endpoint if endpoint in {"enabled", "disabled"} else None,
        hop_limit if hop_limit is not None and hop_limit <= 64 else None,
        **template,
    )


def _read(source, key, region, decode, *, snapshot=None):
    status = source.status if source else "not_collected"
    if source is None or source.entry is None:
        return None, None, status
    origin = Origin(snapshot or source.snapshot, key, region)
    if status != "collected":
        return None, origin, status
    rows = decode(source.entry.data)
    return rows, origin, "malformed" if rows is None else None


def instance_metadata(inventory, templates, *, regions, resources=None):
    """Use inventory and template settings independently; only report verified absence."""
    instance_sources = {source.region: source for source in inventory.regions}
    template_sources = {source.region: source for source in templates}
    instances, versions, limits, empty = [], [], [], []
    for region in regions:
        instance_rows, origin, status = _read(
            instance_sources.get(region),
            EC2_KEY,
            region,
            _instance_rows,
            snapshot=inventory.snapshot,
        )
        if instance_rows is None:
            limits.append(Limit("inventory_unavailable", region, origin, status))
        elif not instance_rows:
            empty.append(origin)
        else:
            selected = [
                _metadata(origin, resource, row)
                for resource, row in sorted(instance_rows.items())
                if resources is None or resource in resources
            ]
            instances.extend(selected)
            if any(row.incomplete for row in selected):
                limits.append(Limit("options_incomplete", region, origin))

        template_rows, origin, status = _read(
            template_sources.get(region), TEMPLATES_KEY, region, _template_rows
        )
        if template_rows is None:
            limits.append(Limit("templates_unavailable", region, origin, status))
            continue
        selected = []
        selectors_incomplete = False
        for template_id, (name, by_number, roles) in sorted(template_rows.items()):
            if resources is not None and template_id not in resources and name not in resources:
                continue
            selectors_incomplete |= len(roles) != 2
            for number, data in sorted(by_number.items()):
                designations = tuple(role for role, selected in roles.items() if selected == number)
                selected.append(
                    _metadata(
                        origin,
                        template_id,
                        data,
                        template_name=name,
                        version=number,
                        roles=designations or (("other",) if len(roles) == 2 else ("unknown",)),
                    )
                )
        versions.extend(selected)
        if selectors_incomplete:
            limits.append(Limit("selectors_unverified", region, origin))
        if any(row.incomplete for row in selected):
            limits.append(Limit("options_incomplete", region, origin))
    return MetadataResult(
        tuple(instances),
        tuple(versions),
        tuple(limits),
        tuple(empty),
        bool(regions) and len(empty) == len(regions),
    )
