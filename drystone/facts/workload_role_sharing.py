"""Item 6.3: page-ready groups over the role assignments already resolved by 5.7."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.facts.iam.workload_roles import LAMBDA_KEY
from drystone.facts.workload_inventory import _EC2_STATES
from drystone.project.snapshots import LinkedInventoryEvidence

FACT = "drystone.facts.workload_role_sharing:workload_role_sharing"


@dataclass(frozen=True)
class RoleUse:
    kind: str
    resource: str
    state: str
    role: str | None
    observation: dict

    @property
    def sharing_eligible(self) -> bool:
        return self.role is not None and self.observation.get("sharing_eligible", True)


@dataclass(frozen=True)
class RoleGroup:
    role: str
    uses: tuple[RoleUse, ...]
    shared: bool

    @property
    def witnesses(self) -> tuple[RoleUse, ...]:
        """Bound the group header; the full list and its citations follow in the detail."""
        eligible = (use for use in self.uses if use.sharing_eligible)
        first = next(eligible, self.uses[0])
        return (first, next(eligible)) if self.shared else (first,)


@dataclass(frozen=True)
class RoleSharing:
    groups: tuple[RoleGroup, ...]
    unassigned: tuple[RoleUse, ...]
    coverage: tuple[tuple[str, dict], ...]


def _instance_states(inventory: LinkedInventoryEvidence) -> dict:
    states = {}
    for regional in inventory.regions:
        if regional.status != "collected" or regional.entry is None:
            continue
        data = regional.entry.data
        rows = data.get("resources") if isinstance(data, Mapping) else None
        if not isinstance(rows, (tuple, list)):
            continue
        for row in rows:
            if not isinstance(row, Mapping) or not isinstance(row.get("InstanceId"), str):
                continue
            raw = row.get("State")
            value = raw.get("Name") if isinstance(raw, Mapping) else None
            state = value if isinstance(value, str) and value in _EC2_STATES else "unknown"
            key = regional.region, row["InstanceId"]
            if states.setdefault(key, state) != state:
                states[key] = "unknown"
    return states


def _selected_task_role(row):
    if row["status"] != "configured":
        return None
    # 5.7 identifies which saved value won; never resolve from raw task configuration here.
    return row[
        "override_role_arn" if row["configured_from"] == "task_override" else "definition_role_arn"
    ]


def _order(use):
    return use.observation["region"], use.kind, use.resource


def workload_role_sharing(
    assignments: dict,
    ec2_inventory: LinkedInventoryEvidence,
    *,
    region: str | None = None,
    role: str | None = None,
) -> RoleSharing:
    """Project 5.7 records into display groups, adding only saved workload context."""
    grouped, unassigned, coverage = defaultdict(list), [], []
    instance_states = _instance_states(ec2_inventory)
    task_states = {
        (row["region"], row["task_arn"]): row["observed_state"].lower()
        for row in assignments["ecs_records"]
        if row["observation"] == "ecs_task"
    }

    def add(kind, row, resource, state, arn):
        if role is not None and role != arn:
            return
        use = RoleUse(kind, resource, state, arn, row)
        if arn is None:
            unassigned.append(use)
        else:
            grouped[arn].append(use)

    for row in assignments["records"]:
        if region not in (None, row["region"]):
            continue
        kind = "lambda" if row["key"] == LAMBDA_KEY else "ec2"
        if "status" in row:
            coverage.append((kind, row))
        elif kind == "lambda":
            add(kind, row, row["function_name"], "unknown", row.get("role_arn"))
        else:
            resource = row["instance_id"]
            state = instance_states.get((row["region"], resource), "unknown")
            add(kind, row, resource, state, row.get("role_arn"))

    for row in assignments["ecs_records"]:
        if region not in (None, row["region"]):
            continue
        if row["observation"] == "ecs_region":
            coverage.append(("task", row))
        elif row.get("role_type") == "task_role":
            resource = row["task_arn"]
            add(
                "task",
                row,
                resource,
                task_states[row["region"], resource],
                _selected_task_role(row),
            )

    # 5.7 is authoritative about sharing. A region filter narrows its eligible witnesses.
    shared = {
        group["role_arn"] for group in assignments["role_groups"] if group["observed_workloads"] > 1
    }
    return RoleSharing(
        tuple(
            RoleGroup(
                arn,
                tuple(sorted(uses, key=_order)),
                arn in shared and (region is None or sum(use.sharing_eligible for use in uses) > 1),
            )
            for arn, uses in sorted(grouped.items())
        ),
        tuple(sorted(unassigned, key=_order)),
        tuple(coverage),
    )
