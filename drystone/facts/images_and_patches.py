"""Item 6.6 observations derived from verified, saved regional evidence."""

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from drystone.collect.aws.ec2_images import INSTANCE_IMAGES, INSTANCE_INVENTORY
from drystone.facts.tables import Origin

FACT = "drystone.facts.images_and_patches:images_and_patches"
REPOSITORIES = "ecr/repositories"
# Optional AWS InstancePatchStates payload. The current collector does not read it;
# neither Inspector account enablement nor SSM parameter metadata reports patches.
PATCH_STATES = "ssm/instance_patch_states"
PATCH_COUNTS = (
    ("InstalledCount", "installed"),
    ("MissingCount", "missing"),
    ("FailedCount", "failed"),
    ("InstalledPendingRebootCount", "pending_reboot"),
    ("AvailableSecurityUpdateCount", "security_updates"),
)
_TAG_MODES = {
    "MUTABLE": "mutable",
    "IMMUTABLE": "immutable",
    "MUTABLE_WITH_EXCLUSION": "mutable_with_exclusion",
    "IMMUTABLE_WITH_EXCLUSION": "immutable_with_exclusion",
}


@dataclass(frozen=True)
class MachineImage:
    region: str
    image_id: str
    instances: int
    visible: bool
    age_days: int | None
    owner_id: str | None
    owner_alias: str | None
    public: bool | None
    marketplace: bool | None
    origins: tuple[Origin, ...]


@dataclass(frozen=True)
class Repository:
    region: str
    name: str
    arn: str | None
    tag_mode: str | None
    scan_on_push: bool | None
    origin: Origin

    @property
    def propose_finding(self) -> bool:
        return self.scan_on_push is False and self.tag_mode in {
            "mutable",
            "mutable_with_exclusion",
            "immutable_with_exclusion",
        }


@dataclass(frozen=True)
class PatchStatus:
    region: str
    instance_id: str
    counts: tuple[tuple[str, int], ...]
    origins: tuple[Origin, ...]


@dataclass(frozen=True)
class Limit:
    kind: str
    region: str
    origins: tuple[Origin, ...]


def _string(row, key):
    value = row.get(key)
    return value if isinstance(value, str) and value else None


def _bool(row, key):
    value = row.get(key)
    return value if type(value) is bool else None


def _age(date, captured_at):
    if date:
        try:
            created = datetime.fromisoformat(date)
            if created.tzinfo is not None and created <= captured_at:
                return (captured_at - created).days
        except (ValueError, OverflowError):
            pass
    return None


def _available(source):
    return source is not None and source.status == "collected" and source.entry is not None


def _data(source):
    return source.entry.data if _available(source) else None


def _origin(source, key, *, snapshot=None):
    if source is not None and source.entry is not None:
        name = snapshot or getattr(source, "snapshot", None)
        if name is not None:
            return (Origin(name, key, source.region),)
    return ()


def _rows(data, field=None):
    if field and isinstance(data, Mapping):
        data = data.get(field)
    return data if isinstance(data, (tuple, list)) else None


def repository_controls(sources, *, resources=None):
    """Use repository controls, not image scan results or registry defaults."""
    repositories, limits = [], []
    for source in sources:
        origins = _origin(source, REPOSITORIES)
        rows = _rows(_data(source))
        if rows is None or any(
            not isinstance(row, Mapping)
            or not _string(row, "RepositoryName")
            or row.get("Status", "collected") != "collected"
            for row in rows
        ):
            limits.append(Limit("repository_unavailable", source.region, origins))
            continue
        for row in rows:
            name, arn = row["RepositoryName"], _string(row, "RepositoryArn")
            if resources is None or name in resources or arn in resources:
                repositories.append(
                    Repository(
                        source.region,
                        name,
                        arn,
                        _TAG_MODES.get(_string(row, "ImageTagMutability")),
                        _bool(row, "ScanOnPush"),
                        origins[0],
                    )
                )
    return sorted(repositories, key=lambda row: (row.region, row.name)), limits


def _machine_images(region, inventory, origin, source, resources):
    image_origin = _origin(source, INSTANCE_IMAGES)
    origins = (*origin, *image_origin)
    refs = Counter(
        image
        for row in inventory
        if isinstance(row, Mapping) and (image := _string(row, "ImageId"))
    )
    if not refs:
        return [], Limit("no_image_ids", region, origin)
    raw = _rows(_data(source))
    rows = {}
    if raw is not None:
        for row in raw:
            image = _string(row, "ImageId") if isinstance(row, Mapping) else None
            if image not in refs or image in rows or _bool(row, "Visible") is None:
                break
            rows[image] = row
        else:
            if rows.keys() == refs.keys():
                return [
                    MachineImage(
                        region,
                        image,
                        refs[image],
                        row["Visible"],
                        _age(_string(row, "CreationDate"), source.entry.collected_at),
                        _string(row, "OwnerId"),
                        _string(row, "ImageOwnerAlias"),
                        _bool(row, "Public"),
                        _bool(row, "Marketplace"),
                        origins,
                    )
                    for image, row in sorted(rows.items())
                    if resources is None or image in resources
                ], None
    return [], Limit("image_evidence_incomplete", region, origins)


def _patch_status(source, inventory, origin, resources):
    rows = _rows(_data(source), "InstancePatchStates")
    origins = _origin(source, PATCH_STATES)
    if rows is None:
        return []
    if resources is not None:
        selected = {
            _string(row, "InstanceId")
            for row in inventory or ()
            if isinstance(row, Mapping) and _string(row, "ImageId") in resources
        }
        origins += origin
    result = []
    for row in rows:
        if not isinstance(row, Mapping) or not (instance := _string(row, "InstanceId")):
            continue
        if resources is not None and instance not in selected:
            continue
        counts = tuple(
            (label, row[key])
            for key, label in PATCH_COUNTS
            if type(row.get(key)) is int and row[key] >= 0
        )
        if counts:
            result.append(PatchStatus(source.region, instance, counts, origins))
    return sorted(result, key=lambda row: row.instance_id)


def images_and_patches(inventory, images, repositories, patches, *, regions, resources=None):
    refs = {row.region: row for row in inventory.regions}
    image_sources = {row.region: row for row in images}
    patch_sources = {row.region: row for row in patches}
    images, states, limits = [], [], []
    for region in regions:
        source = refs.get(region)
        origin = _origin(source, INSTANCE_INVENTORY, snapshot=inventory.snapshot)
        rows = _rows(_data(source), "resources")
        if rows is None:
            limits.append(Limit("instance_inventory_unavailable", region, origin))
        else:
            observations, limit = _machine_images(
                region, rows, origin, image_sources.get(region), resources
            )
            images.extend(observations)
            if limit is not None:
                limits.append(limit)
        states.extend(_patch_status(patch_sources.get(region), rows, origin, resources))
    repos, repo_limits = repository_controls(
        (source for source in repositories if source.region in regions), resources=resources
    )
    return images, repos, states, (*limits, *repo_limits)
