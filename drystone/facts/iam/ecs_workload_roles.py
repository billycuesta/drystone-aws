"""Read saved ECS observations and resolve each configured role independently."""

from collections.abc import Mapping

from drystone.audit.ecs_archive import (
    CLUSTER_ARN,
    DEFINITION_ARN,
    ECS_DEFINITION_ACTION,
    ECS_DEFINITIONS_KEY,
    ECS_TASKS_KEY,
    OBSERVED_STATES,
    complete_task,
    definition_identity_status,
    scoped_arn,
    scoped_role_arn,
    task_evidence,
    task_in_cluster,
)
from drystone.project.snapshots import RegionalCaptureEvidence

_COVERAGE = {"collected", "access_denied", "service_disabled", "error", "partial", "not_collected"}
_DEFINITION_GAPS = {
    "access_denied",
    "service_disabled",
    "error",
    "malformed",
    "revision_mismatch",
    "scope_mismatch",
}
_ROLES = (("task_role", "taskRoleArn"), ("execution_role", "executionRoleArn"))


def _status(row, key):
    value = row.get(key)
    return value if isinstance(value, str) and value in _COVERAGE else "malformed"


def _cluster_rows(rows, scope, source, can_describe):
    clusters, tasks, candidates, conflicts = {}, {}, {}, set()
    malformed = False
    for row in rows:
        if not isinstance(row, Mapping) or not scoped_arn(
            CLUSTER_ARN, row.get("clusterArn"), scope
        ):
            malformed = True
            continue
        cluster = row["clusterArn"]
        if cluster in clusters:
            malformed = True
            continue
        description, listing, detail = (
            _status(row, key) for key in ("cluster_description", "task_listing", "task_detail")
        )
        observed, gaps = row.get("tasks"), row.get("task_gaps")
        incomplete = not isinstance(gaps, (tuple, list)) or bool(gaps)
        if not isinstance(observed, (list, tuple)) or (observed and not can_describe):
            observed, incomplete = (), True
        seen = False
        for item in observed:
            task = task_evidence(item)
            arn = task.get("taskArn")
            if task.get("clusterArn") != cluster or not task_in_cluster(arn, cluster):
                incomplete = True
                continue
            if candidates.setdefault(arn, task) != task:
                conflicts.add(arn)
                incomplete = True
            state = task.get("lastStatus")
            if state not in OBSERVED_STATES:
                incomplete |= state is None
                continue
            seen = True
            if not complete_task(task):
                incomplete = True
            record = {"task_arn": arn, "cluster_arn": cluster, "observed_state": state}
            if "taskDefinitionArn" in task:
                record["task_definition_arn"] = task["taskDefinitionArn"]
            if "overrides" in task:
                record["overrides"] = task["overrides"]
            tasks[arn] = record
        statuses = {description, listing, detail}
        if not incomplete and statuses == {"collected"}:
            status = "collected" if seen else "collected_empty"
        elif not seen and "access_denied" in (listing, detail):
            status = "access_denied"
        else:
            status = "partial"
        clusters[cluster] = {
            **source,
            "observation": "ecs_cluster",
            "cluster_arn": cluster,
            "status": status,
            "cluster_description": description,
            "task_listing": listing,
            "task_detail": detail,
        }
    for arn in conflicts:
        tasks.pop(arn, None)
    return clusters.values(), tasks.values(), malformed


def _definition_rows(regional, scope):
    if regional is None:
        return "not_collected", {}, {}
    source = {"key": ECS_DEFINITIONS_KEY, "region": regional.region}
    saved = regional.entry
    if saved is not None and regional.snapshot is not None:
        source.update(snapshot=regional.snapshot, collected_at=saved.collected_at.isoformat())
    if regional.status != "collected":
        return regional.status, source, {}
    if saved is None or not isinstance(saved.data, Mapping):
        return "malformed", source, {}
    rows = saved.data.get("definitions")
    if not isinstance(rows, (tuple, list)):
        return "malformed", source, {}
    if ECS_DEFINITION_ACTION not in saved.api_calls:
        return ("malformed" if rows else "not_collected"), source, {}
    indexed = {}
    for row in rows:
        if isinstance(row, Mapping) and scoped_arn(DEFINITION_ARN, row.get("requestedArn"), scope):
            ref = row["requestedArn"]
            if indexed.setdefault(ref, row) != row:
                indexed[ref] = {"status": "conflicting"}
    return "not_observed", source, indexed


def _definition_role(row, ref, field, scope):
    status = row.get("status")
    if not isinstance(status, str):
        return "malformed", None
    if status in _DEFINITION_GAPS or status == "conflicting":
        return status, None
    base = row.get("definition")
    if status not in ("collected", "partial") or not isinstance(base, Mapping):
        return "malformed", None
    identity = definition_identity_status(ref, base)
    if identity != "exact":
        return identity, None
    return _role_field(base, field, scope, base.get("roleFieldsComplete") is True)


def _role_field(values, field, scope, complete):
    if field not in values:
        return ("not_configured" if complete else "partial"), None
    arn = scoped_role_arn(values[field], scope)
    return ("configured", arn) if arn else ("invalid", None)


def _role_records(task, source, definitions, scope):
    default_status, definition_source, rows = definitions
    ref = task.get("task_definition_arn")
    overrides = task.get("overrides")
    for role_type, field in _ROLES:
        base_status, base_value = default_status, None
        if not ref:
            base_status = (
                "invalid_reference" if "task_definition_arn" in task else "missing_reference"
            )
        elif ref in rows:
            base_status, base_value = _definition_role(rows[ref], ref, field, scope)
        override_status, override_value = (
            _role_field(overrides, field, scope, True)
            if isinstance(overrides, Mapping)
            else ("invalid" if "overrides" in task else "not_observed", None)
        )
        record = {
            **source,
            "observation": "ecs_role",
            "task_arn": task["task_arn"],
            "role_type": role_type,
            "status": "unresolved",
            "override_status": override_status,
            "definition_status": base_status,
        }
        if ref:
            record["task_definition_arn"] = ref
            if "snapshot" in definition_source:
                record["sources"] = {"definition": definition_source}
        if base_value:
            record["definition_role_arn"] = base_value
        if override_value:
            record.update(
                status="configured",
                configured_from="task_override",
                override_role_arn=override_value,
            )
        elif override_status == "not_configured":
            if base_value:
                record.update(status="configured", configured_from="task_definition")
            elif base_status == "not_configured":
                record["status"] = "no_role_configured"
        if role_type == "task_role" and record["status"] == "configured":
            record["observed_state"] = task["observed_state"]
        yield record


def ecs_task_records(
    regions: tuple[RegionalCaptureEvidence, ...],
    *,
    account_id: str,
    partition: str,
    definition_regions: tuple[RegionalCaptureEvidence, ...] = (),
):
    by_region = {regional.region: regional for regional in definition_regions}
    for regional in regions:
        scope = (partition, regional.region, account_id)
        source = {"key": ECS_TASKS_KEY, "region": regional.region}
        status = regional.status
        source_coverage = {}
        saved = regional.entry
        clusters = tasks = ()
        if saved is not None and regional.snapshot is not None:
            source.update(snapshot=regional.snapshot, collected_at=saved.collected_at.isoformat())
            if status == "collected":
                data = saved.data
                if (
                    not isinstance(data, Mapping)
                    or not isinstance(data.get("clusters"), (list, tuple))
                    or "ecs:ListClusters" not in saved.api_calls
                ):
                    status = "malformed"
                else:
                    listing = _status(data, "cluster_listing")
                    clusters, tasks, malformed = _cluster_rows(
                        data["clusters"],
                        scope,
                        source,
                        "ecs:DescribeTasks" in saved.api_calls,
                    )
                    if (
                        malformed
                        or listing != "collected"
                        or any(
                            c["status"] not in ("collected", "collected_empty") for c in clusters
                        )
                    ):
                        status = "partial"
                    else:
                        status = "collected" if tasks else "collected_empty"
                    source_coverage = {"cluster_listing": listing}
        yield {**source, **source_coverage, "observation": "ecs_region", "status": status}
        yield from clusters
        if tasks:
            definitions = _definition_rows(by_region.get(regional.region), scope)
            for task in tasks:
                yield {**source, "observation": "ecs_task", **task}
                yield from _role_records(task, source, definitions, scope)
