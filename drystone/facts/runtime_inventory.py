"""Item 6.2: observed workload software, without lifecycle or contents inferences."""

import json
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files

from drystone.audit.ecs_archive import ECS_DEFINITIONS_KEY
from drystone.facts.containers import ecs_definitions
from drystone.facts.iam.workload_roles import EC2_KEY, LAMBDA_KEY
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.runtime_inventory:runtime_inventory"
RUNTIME_TYPES = ("lambda_runtime", "lambda_layer", "ec2_image", "ecs_image")
_KIND_ORDER = (*RUNTIME_TYPES, "lambda_container", "lambda_missing", "ec2_missing")


@dataclass(frozen=True)
class RuntimeUse:
    source: RegionalCaptureEvidence
    resource: str
    package: str = ""
    architectures: tuple[str, ...] = ()
    launched: str = ""
    container: int | None = None


@dataclass(frozen=True)
class RuntimeGroup:
    kind: str
    version: str
    platform: str
    uses: tuple[RuntimeUse, ...]


@dataclass(frozen=True)
class RuntimeInventory:
    groups: tuple[RuntimeGroup, ...]
    coverage: tuple[tuple[str, str, RegionalCaptureEvidence], ...]


@lru_cache(maxsize=1)
def support_sources() -> dict:
    """Return local source pointers, not cached support verdicts."""
    catalog = files("drystone.phases").joinpath("catalog", "runtime-support-sources.json")
    return json.loads(catalog.read_text(encoding="utf-8"))


def _text(row, key):
    value = row.get(key) if isinstance(row, Mapping) else None
    return value if isinstance(value, str) and value.isprintable() else ""


def _sequence(row, key):
    value = row.get(key) if isinstance(row, Mapping) else None
    return value if isinstance(value, (list, tuple)) else ()


def runtime_inventory(
    inventory: Mapping[str, tuple[RegionalCaptureEvidence, ...]],
    *,
    account_id: str,
    partition: str,
    runtime: str | None = None,
) -> RuntimeInventory:
    """Group cited observations by exact version (and platform for EC2)."""
    groups = defaultdict(list)
    coverage = []
    for key, workload_type in ((LAMBDA_KEY, "lambda"), (EC2_KEY, "ec2")):
        for source in inventory.get(key, ()):
            status = source.status
            if status == "collected" and source.entry is not None:
                data = source.entry.data
                rows = data.get("resources") if isinstance(data, Mapping) else None
                if not isinstance(rows, (tuple, list)):
                    status = "malformed"
                else:
                    count = data.get("count")
                    status = "collected" if rows else "collected_empty"
                    if type(count) is not int or count != len(rows):
                        status = "malformed"
                    for row in rows:
                        if key == LAMBDA_KEY:
                            _add_function(groups, source, row)
                        else:
                            _add_instance(groups, source, row)
            coverage.append((workload_type, status, source))
    for source in inventory.get(ECS_DEFINITIONS_KEY, ()):
        revisions, status = ecs_definitions(source, account_id=account_id, partition=partition)
        for row in revisions:
            if not row.containers:
                status = "partial"
            for i, container in enumerate(row.containers, 1):
                if container.image:
                    groups["ecs_image", container.image, ""].append(
                        RuntimeUse(source, row.arn, container=i)
                    )
                else:
                    status = "partial"
        coverage.append(("ecs_definition", status, source))
    return RuntimeInventory(
        tuple(
            RuntimeGroup(kind, version, platform, tuple(sorted(uses, key=_use_order)))
            for (kind, version, platform), uses in sorted(
                groups.items(), key=lambda item: (_KIND_ORDER.index(item[0][0]), *item[0][1:])
            )
            if runtime is None or runtime in (version or None, platform or None)
        ),
        tuple(coverage),
    )


def _use_order(use: RuntimeUse):
    return use.source.region, use.resource


def _add_function(groups, source, row):
    package = _text(row, "PackageType")
    version = "" if package == "Image" else _text(row, "Runtime")
    kind = (
        "lambda_container"
        if package == "Image"
        else "lambda_runtime"
        if version
        else "lambda_missing"
    )
    use = RuntimeUse(
        source,
        _text(row, "FunctionName") or _text(row, "FunctionArn"),
        package,
        tuple(
            arch
            for arch in _sequence(row, "Architectures")
            if isinstance(arch, str) and arch.isprintable()
        ),
    )
    groups[kind, version, ""].append(use)
    for layer in sorted({_text(layer, "Arn") for layer in _sequence(row, "Layers")} - {""}):
        groups["lambda_layer", layer, ""].append(use)


def _add_instance(groups, source, row):
    image, platform = _text(row, "ImageId"), _text(row, "PlatformDetails")
    kind = "ec2_image" if image and platform else "ec2_missing"
    groups[kind, image, platform].append(
        RuntimeUse(source, _text(row, "InstanceId"), launched=_text(row, "LaunchTime"))
    )
