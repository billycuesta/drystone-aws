"""Item 6.1: inventory and dated observations, without deployment or use inferences."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime

from drystone.facts.iam.ecs_workload_roles import ecs_task_records
from drystone.facts.iam.workload_roles import EC2_KEY, LAMBDA_KEY
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.workload_inventory:workload_inventory"
TEMPLATES_KEY = "ec2/launch_templates"
WORKLOAD_TYPES = ("ec2", "lambda", "task")
SIGNAL_TYPES = ("stopped_instance", "function_modified", "empty_cluster")
_EC2_STATES = {"pending", "running", "shutting-down", "terminated", "stopping", "stopped"}
_SOURCE_TYPES = {EC2_KEY: "ec2", LAMBDA_KEY: "lambda", TEMPLATES_KEY: "template"}


@dataclass(frozen=True)
class InventoryRow:
    kind: str
    source: RegionalCaptureEvidence
    resource: str = ""
    state: str = ""
    event_date: date | None = None
    days: int | None = None
    snapshot_date: date | None = None
    alternate_id: str = ""


@dataclass(frozen=True)
class WorkloadInventory:
    workloads: tuple[InventoryRow, ...]
    definitions: tuple[InventoryRow, ...]
    signals: tuple[InventoryRow, ...]
    coverage: tuple[InventoryRow, ...]


def _text(row, key):
    value = row.get(key) if isinstance(row, Mapping) else None
    return value if isinstance(value, str) and value.isprintable() else ""


def _utc_date(value):
    try:
        stamp = datetime.fromisoformat(value)
        return (stamp.astimezone(UTC) if stamp.tzinfo else stamp).date()
    except (ValueError, OverflowError):
        return None


def _order(row: InventoryRow):
    return row.source.region, row.resource


def workload_inventory(
    inventory_sources: Mapping[str, tuple[RegionalCaptureEvidence, ...]],
    ecs_sources: tuple[RegionalCaptureEvidence, ...],
    *,
    snapshot_dates: Mapping[str, date],
    account_id: str,
    partition: str,
) -> WorkloadInventory:
    """Use only provided verified sources, leaving unavailable coverage separate from counts."""
    workloads, signals, coverage = [], [], []
    definitions = {}
    for key, kind in _SOURCE_TYPES.items():
        group = []
        for source in inventory_sources.get(key, ()):
            status = source.status
            if status == "collected" and source.entry is not None:
                data = source.entry.data
                rows = data.get("resources") if isinstance(data, Mapping) else data
                if not isinstance(rows, (tuple, list)):
                    status = "malformed"
                elif key == TEMPLATES_KEY:
                    status = "collected" if rows else "collected_empty"
                    for row in rows:
                        if template := _text(row, "LaunchTemplateId"):
                            definitions[kind, source.region, template] = InventoryRow(
                                kind,
                                source,
                                template,
                                alternate_id=_text(row, "LaunchTemplateName"),
                            )
                        else:
                            status = "malformed"
                else:
                    count = data.get("count") if isinstance(data, Mapping) else None
                    status = "collected" if rows else "collected_empty"
                    if type(count) is not int or count != len(rows):
                        status = "malformed"
                    for row in rows:
                        observation, signal = _workload(kind, row, source, snapshot_dates)
                        group.append(observation)
                        if signal is not None:
                            signals.append(signal)
            coverage.append(InventoryRow(kind, source, state=status))
        workloads.extend(sorted(group, key=_order))

    by_region = {source.region: source for source in ecs_sources}
    tasks = []
    for record in ecs_task_records(ecs_sources, account_id=account_id, partition=partition):
        source = by_region[record["region"]]
        match record["observation"]:
            case "ecs_task":
                tasks.append(
                    InventoryRow(
                        "task", source, record["task_arn"], record["observed_state"].lower()
                    )
                )
                if ref := record.get("task_definition_arn"):
                    definitions["definition", source.region, ref] = InventoryRow(
                        "definition", source, ref
                    )
            case "ecs_region":
                coverage.append(InventoryRow("task", source, state=record["status"]))
            case "ecs_cluster" if record["status"] == "collected_empty" and source.entry:
                signals.append(
                    InventoryRow(
                        "empty_cluster",
                        source,
                        record["cluster_arn"],
                        snapshot_date=source.entry.collected_at.date(),
                    )
                )
    workloads.extend(sorted(tasks, key=_order))
    return WorkloadInventory(
        tuple(workloads),
        tuple(row for _, row in sorted(definitions.items())),
        tuple(
            sorted(
                signals,
                key=lambda row: (
                    SIGNAL_TYPES.index(row.kind),
                    row.event_date or date.min,
                    _order(row),
                ),
            )
        ),
        tuple(coverage),
    )


def _workload(kind, row, source, snapshot_dates):
    if kind == "ec2":
        resource = _text(row, "InstanceId")
        state = _text(row.get("State"), "Name") if isinstance(row, Mapping) else ""
        signal = None
        if resource and state == "stopped" and (launched := _utc_date(_text(row, "LaunchTime"))):
            signal = InventoryRow(
                "stopped_instance",
                source,
                resource,
                state,
                launched,
                snapshot_date=source.entry.collected_at.date(),
            )
        return InventoryRow(
            kind, source, resource, state if state in _EC2_STATES else "unknown"
        ), signal

    arn = _text(row, "FunctionArn")
    resource = _text(row, "FunctionName") or arn
    signal = None
    if (
        resource
        and (modified := _utc_date(_text(row, "LastModified")))
        and (snapshot_date := snapshot_dates.get(source.snapshot))
        and modified <= snapshot_date
    ):
        signal = InventoryRow(
            "function_modified",
            source,
            resource,
            event_date=modified,
            days=(snapshot_date - modified).days,
            snapshot_date=snapshot_date,
            alternate_id=arn,
        )
    return InventoryRow(kind, source, resource, "unknown", alternate_id=arn), signal
