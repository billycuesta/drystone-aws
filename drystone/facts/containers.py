"""Item 6.9: observations from saved ECS revisions and the EKS control plane."""

from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.ecs_archive import (
    DEFINITION_ARN,
    ECS_DEFINITION_ACTION,
    TASK_MODES,
    definition_identity_status,
    scoped_arn,
)
from drystone.audit.eks_clusters_archive import LOG_TYPES, cluster_name, cluster_version
from drystone.facts.iam.ecs_workload_roles import ecs_task_records
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.containers:containers"
CATEGORY = "privileged_container_or_host_networking"
_READABLE = {"collected", "collected_empty"}
_SEQUENCE = (list, tuple)


@dataclass(frozen=True)
class Container:
    image: str = ""
    privileged: bool = False


@dataclass(frozen=True)
class Definition:
    source: RegionalCaptureEvidence
    arn: str
    containers: tuple[Container, ...] = ()
    host_modes: tuple[str, ...] = ()
    complete: bool = False

    @property
    def privileged(self):
        return tuple(i for i, row in enumerate(self.containers, 1) if row.privileged)

    @property
    def flagged(self):
        return bool(self.host_modes or self.privileged)


@dataclass(frozen=True)
class Cluster:
    source: RegionalCaptureEvidence
    name: str
    version: str
    enabled: tuple[str, ...] | None


@dataclass(frozen=True)
class Coverage:
    source: RegionalCaptureEvidence
    kind: str
    status: str

    @property
    def gap(self):
        return self.status not in _READABLE and self.status != "absent"


@dataclass(frozen=True)
class Containers:
    definitions: tuple[Definition, ...]
    clusters: tuple[Cluster, ...]
    coverage: tuple[Coverage, ...]
    absence_sources: tuple[RegionalCaptureEvidence, ...]


def _status(source, rows):
    if source.status != "collected":
        return source.status
    if not isinstance(rows, _SEQUENCE):
        return "malformed"
    return "collected" if rows else "collected_empty"


def _definition(source, ref, row):
    saved = row.get("definition")
    if (
        row.get("status") not in ("collected", "partial")
        or not isinstance(saved, Mapping)
        or definition_identity_status(ref, saved) != "exact"
    ):
        return Definition(source, ref)
    host_modes = tuple(key for key in TASK_MODES if saved.get(key) == "host")
    containers = []
    complete = saved.get("securityFieldsComplete") is True and all(
        key not in saved or saved[key] in values for key, values in TASK_MODES.items()
    )
    rows = saved.get("containerDefinitions")
    if not isinstance(rows, _SEQUENCE) or not rows:
        return Definition(source, ref, host_modes=host_modes)
    for container in rows:
        if not isinstance(container, Mapping):
            complete = False
            containers.append(Container())
            continue
        image = container.get("image")
        complete &= "privileged" not in container or type(container["privileged"]) is bool
        containers.append(
            Container(
                image if isinstance(image, str) and image.isprintable() else "",
                container.get("privileged") is True,
            )
        )
    return Definition(source, ref, tuple(containers), host_modes, complete)


def ecs_definitions(source: RegionalCaptureEvidence, *, account_id: str, partition: str):
    """Keep exact scoped revisions, but never trust conflicting or failed descriptions."""
    data = source.entry.data if source.entry else None
    rows = data.get("definitions") if isinstance(data, Mapping) else None
    status = _status(source, rows)
    if status != "collected":
        return (), status
    if ECS_DEFINITION_ACTION not in source.entry.api_calls:
        return (), "malformed"
    scope = (partition, source.region, account_id)
    indexed = {}
    for row in rows:
        if not isinstance(row, Mapping) or not scoped_arn(
            DEFINITION_ARN, row.get("requestedArn"), scope
        ):
            status = "partial"
            continue
        ref = row["requestedArn"]
        if indexed.setdefault(ref, row) != row:
            indexed[ref] = {}
            status = "partial"
    return tuple(_definition(source, ref, row) for ref, row in sorted(indexed.items())), status


def _eks(source):
    data = source.entry.data if source.entry else None
    status = _status(source, data)
    if status != "collected":
        return (), status
    indexed = {}
    for row in data:
        if not isinstance(row, Mapping) or not cluster_name(name := row.get("name")):
            status = "partial"
            continue
        if indexed.setdefault(name, row) != row:
            indexed[name] = {}
            status = "partial"
    clusters = []
    for name, row in sorted(indexed.items()):
        version = row.get("version")
        enabled = row.get("enabledLogTypes")
        version = version if cluster_version(version) else ""
        enabled = (
            tuple(sorted(set(enabled)))
            if isinstance(enabled, _SEQUENCE) and all(kind in LOG_TYPES for kind in enabled)
            else None
        )
        if not version or enabled is None:
            status = "partial"
        clusters.append(Cluster(source, name, version, enabled))
    return tuple(clusters), status


def containers(tasks, definitions, clusters, *, account_id, partition, resources=None):
    """Apply exact resource filters to observations, not to the evidence limits."""
    scope = {"account_id": account_id, "partition": partition}
    selected = None if resources is None else frozenset(resources)
    coverage, revisions, eks, absence = [], [], [], []
    observed_refs = {}
    for source in tasks:
        region, *rows = ecs_task_records((source,), **scope)
        status = region["status"]
        refs = {row.get("task_definition_arn") for row in rows if row["observation"] == "ecs_task"}
        observed_refs[source.region] = refs
        if status in _READABLE and not rows:
            status = "absent"
            absence.append(source)
        coverage.append(Coverage(source, "tasks", status))
    for source in definitions:
        rows, status = ecs_definitions(source, **scope)
        if status in _READABLE and (
            any(not row.complete for row in rows)
            or observed_refs.get(source.region, set()) != {row.arn for row in rows}
        ):
            status = "partial"
        coverage.append(Coverage(source, "definitions", status))
        revisions.extend(row for row in rows if selected is None or row.arn in selected)
    for source in clusters:
        rows, status = _eks(source)
        if status == "collected_empty":
            status = "absent"
            absence.append(source)
        coverage.append(Coverage(source, "clusters", status))
        eks.extend(row for row in rows if selected is None or row.name in selected)
    # Absence requires complete captured ECS and EKS cluster listings in all regions,
    # and no contradictory or incomplete ECS definition evidence.
    regions = {source.region for source in tasks}
    absent = (
        bool(regions)
        and all({source.region for source in group} == regions for group in (definitions, clusters))
        and all(
            row.status == ("collected_empty" if row.kind == "definitions" else "absent")
            for row in coverage
        )
    )
    return Containers(
        tuple(revisions), tuple(eks), tuple(coverage), tuple(absence) if absent else ()
    )
