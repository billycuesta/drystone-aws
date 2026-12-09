"""Read-only full-snapshot evidence of observed ECS tasks in the confirmed regions."""

from collections.abc import Mapping

from botocore.exceptions import ClientError

from drystone.audit.ecs_archive import (
    CLUSTER_ARN,
    DESCRIBE_DEFINITION,
    ECS_DEFINITION_ACTION,
    ECS_DEFINITIONS_KEY,
    ECS_TASK_ACTIONS,
    ECS_TASKS_KEY,
    OBSERVED_STATES,
    archive_response,
    aws_error_code,
    complete_task,
    definition_read_status,
    failure_status,
    scoped_arn,
    task_in_cluster,
)
from drystone.collect.base import CollectionContext, Collector, _build_entry
from drystone.collect.errors import SERVICE_DISABLED_CODES
from drystone.core.evidence import CollectionStatus


def _request_error(exc):
    details = exc.response.get("Error") if isinstance(exc, ClientError) else None
    return _error_details(details, type(exc).__name__)


def _error_details(details, fallback=None):
    code = aws_error_code(details.get("Code") if isinstance(details, Mapping) else fallback)
    status = "service_disabled" if code in SERVICE_DISABLED_CODES else failure_status(code)
    return status, code


def _batches(arns):
    arns = list(arns)
    for start in range(0, len(arns), 100):
        yield arns[start : start + 100]


def _enumerate(paginator, key, valid, **params):
    arns = {}
    status, code = "collected", None
    try:
        for page in paginator.paginate(**params):
            rows = page.get(key) if isinstance(page, Mapping) else None
            if not isinstance(rows, list):
                status, code = "error", "InvalidEcsListing"
                continue
            for arn in rows:
                if valid(arn):
                    arns[arn] = None
                else:
                    status, code = "error", "InvalidEcsListing"
    except Exception as exc:  # noqa: BLE001 - preserve IDs from earlier pages
        status, code = _request_error(exc)
    return list(arns), "partial" if arns and status != "collected" else status, code


def _aggregate(statuses):
    statuses = set(statuses)
    if not statuses:
        return "collected"
    return next(iter(statuses)) if len(statuses) == 1 else "partial"


def _batch(response, requested, operation, key, arn_field):
    """Keep independent successes; a missing or contradicted item is a gap."""
    if not isinstance(response, Mapping):
        return {}, dict.fromkeys(requested, "error"), True
    safe = archive_response(operation, response)
    expected = set(requested)
    records, gaps = {}, {}
    invalid = any(field in response and field not in safe for field in (key, "failures"))
    for row in safe.get(key, ()):
        arn = row.get(arn_field)
        if arn not in expected:
            invalid = True
        elif records.setdefault(arn, row) != row:
            gaps[arn] = "error"
    for failure in safe.get("failures", ()):
        arn = failure.get("arn")
        if arn not in expected:
            invalid = True
        else:
            status = failure_status(failure["reason"])
            if gaps.setdefault(arn, status) != status:
                gaps[arn] = "error"
    for arn in requested:
        if arn not in records:
            gaps.setdefault(arn, "error")
        elif arn in gaps:
            del records[arn]
    return records, gaps, invalid


def _definitions(client, clusters):
    # Rows here have already passed observed-state and task/cluster scope checks.
    # Deduplicate the exact ARN across tasks and clusters, without any family lookup.
    refs = dict.fromkeys(
        ref
        for cluster in clusters
        for task in cluster["tasks"]
        if (ref := task.get("taskDefinitionArn"))
    )
    for ref in refs:
        result = {"requestedArn": ref}
        try:
            response = client.describe_task_definition(taskDefinition=ref)
        except Exception as exc:  # noqa: BLE001 - one failed revision must not hide others
            result["status"], result["error_code"] = _request_error(exc)
        else:
            if isinstance(response, Mapping) and "Error" in response:
                result["status"], result["error_code"] = _error_details(response["Error"])
            else:
                projected = archive_response(DESCRIBE_DEFINITION, response) or {}
                definition = projected.get("taskDefinition", {})
                status = definition_read_status(ref, definition)
                result["status"] = status
                if status in ("collected", "partial"):
                    result["definition"] = definition
        yield result


class EcsCollector(Collector):
    service = "ecs"
    produces = {
        ECS_TASKS_KEY: ECS_TASK_ACTIONS,
        ECS_DEFINITIONS_KEY: (*ECS_TASK_ACTIONS, ECS_DEFINITION_ACTION),
    }

    def collect(self, ctx: CollectionContext):
        for region in ctx.regions:
            scope = (ctx.partition, region, ctx.account_id)
            try:
                client = ctx.client("ecs", region)
                clusters, listing, code = _enumerate(
                    client.get_paginator("list_clusters"),
                    "clusterArns",
                    lambda arn, scope=scope: scoped_arn(CLUSTER_ARN, arn, scope),
                )
            except Exception as exc:  # noqa: BLE001 - never persist arbitrary ECS exception text
                clusters = []
                listing, code = _request_error(exc)
            if not clusters and listing != "collected":
                for key in self.produces:
                    yield _build_entry(
                        ctx,
                        key=key,
                        region=region,
                        status=CollectionStatus(listing),
                        data=None,
                        api_calls=ECS_TASK_ACTIONS[:1],
                        code=code,
                        message="ECS cluster enumeration could not be completed.",
                    )
                continue
            descriptions = {}
            for batch in _batches(clusters):
                try:
                    response = client.describe_clusters(clusters=batch)
                except Exception as exc:  # noqa: BLE001 - continue with other cluster reads
                    descriptions.update(dict.fromkeys(batch, _request_error(exc)[0]))
                else:
                    good, gaps, invalid = _batch(
                        response, batch, "DescribeClusters", "clusters", "clusterArn"
                    )
                    descriptions.update(dict.fromkeys(good, "partial" if invalid else "collected"))
                    descriptions.update(gaps)
            records, described_tasks = [], False
            for arn in clusters:
                record, described = self._tasks(client, arn, descriptions[arn])
                records.append(record)
                described_tasks |= described
            actions = ECS_TASK_ACTIONS[: (4 if described_tasks else 3 if records else 1)]
            # Entry status records whether evidence was saved. Coverage inside data
            # distinguishes partial success from a fully reviewed (possibly empty) scope.
            yield _build_entry(
                ctx,
                key=ECS_TASKS_KEY,
                region=region,
                status=CollectionStatus.collected,
                data={"cluster_listing": listing, "clusters": records},
                api_calls=actions,
            )
            definitions = list(_definitions(client, records))
            yield _build_entry(
                ctx,
                key=ECS_DEFINITIONS_KEY,
                region=region,
                status=CollectionStatus.collected,
                data={"definitions": definitions},
                api_calls=(ECS_DEFINITION_ACTION,) if definitions else actions,
            )

    def _tasks(self, client, cluster, description):
        candidates = {}
        listings = []
        # ListTasks filters on desired, not observed state. ECS never sets desired
        # PENDING. Include desired STOPPED candidates that may not have stopped yet.
        for desired in ("RUNNING", "STOPPED"):
            try:
                arns, status, _ = _enumerate(
                    client.get_paginator("list_tasks"),
                    "taskArns",
                    lambda arn: task_in_cluster(arn, cluster),
                    cluster=cluster,
                    desiredStatus=desired,
                )
            except Exception as exc:  # noqa: BLE001 - independent list for the other desired state
                arns, status = [], _request_error(exc)[0]
            candidates.update(dict.fromkeys(arns))
            listings.append(status)
        tasks, task_gaps, details = [], [], []
        for batch in _batches(candidates):
            try:
                response = client.describe_tasks(cluster=cluster, tasks=batch)
            except Exception as exc:  # noqa: BLE001 - continue after an unreadable batch
                records, gaps, invalid = {}, dict.fromkeys(batch, _request_error(exc)[0]), False
            else:
                records, gaps, invalid = _batch(
                    response, batch, "DescribeTasks", "tasks", "taskArn"
                )
            for arn in batch:
                row = records.get(arn, {})
                if row.get("clusterArn") != cluster or "lastStatus" not in row:
                    gaps.setdefault(arn, "error")
                elif row["lastStatus"] in OBSERVED_STATES:
                    if not complete_task(row):
                        gaps[arn] = "partial"
                    tasks.append(row)
                if arn in gaps:
                    task_gaps.append({"taskArn": arn, "status": gaps[arn]})
                details.append(gaps.get(arn, "collected"))
            if invalid:
                details.append("partial")
        listing = _aggregate(listings)
        detail = (
            "not_collected" if not candidates and listing != "collected" else _aggregate(details)
        )
        record = {
            "clusterArn": cluster,
            "cluster_description": description,
            "task_listing": listing,
            "task_detail": detail,
            "tasks": tasks,
            "task_gaps": task_gaps,
        }
        return record, bool(candidates)
