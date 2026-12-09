"""Saved workload role assignments and exact-ARN sharing observations."""

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.ecs_workload_roles import ecs_task_records
from drystone.project.snapshots import LinkedInventoryEvidence, RegionalCaptureEvidence

FACT = "drystone.facts.iam.workload_roles:workload_roles"
LAMBDA_KEY = "inventory/lambda_functions"
EC2_KEY = "inventory/ec2_instances"
AUTHORIZATION_KEY = "iam/authorization_details"
SERVICE_COVERAGE = (
    "Partial service coverage: Lambda and EC2 role analysis; ECS task and task execution role "
    "configuration, including task roles in workload sharing. Other services are not covered."
)

_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_FUNCTION_ARN = re.compile(
    r"arn:(?P<partition>aws(?:-us-gov|-cn)?):lambda:(?P<region>[a-z0-9-]+):"
    r"(?P<account>[0-9]{12}):function:(?P<name>[A-Za-z0-9_-]{1,64})"
)
_IAM_SCOPE = r"arn:(?P<partition>aws(?:-us-gov|-cn)?):iam::(?P<account>[0-9]{12}):"
_IAM_PATH_AND_NAME = r"(?:[!-~]{1,510}/)?[A-Za-z0-9_+=,.@-]{1,128}"
_ROLE_ARN = re.compile(_IAM_SCOPE + r"role/(?:[!-~]{1,510}/)?[A-Za-z0-9_+=,.@-]{1,64}")
_PROFILE_ARN = re.compile(_IAM_SCOPE + r"instance-profile/" + _IAM_PATH_AND_NAME)
_PROFILE_ID = re.compile(r"AIPA[A-Z0-9]{1,124}")
_ROLE_ID = re.compile(r"AROA[A-Z0-9]{1,124}")
_INSTANCE_ID = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")

# Index by both identifiers to catch a match contradicted by a different ID or ARN.
ProfileBindings = dict[str, set[tuple[str, str, str, str]]]


def _lambda_observation(row, *, region: str, account_id: str, partition: str) -> dict | None:
    if not isinstance(row, Mapping):
        return None
    name = row.get("FunctionName")
    arn = row.get("FunctionArn")
    match = _FUNCTION_ARN.fullmatch(arn) if isinstance(arn, str) else None
    scoped = match and (match["partition"], match["region"], match["account"]) == (
        partition,
        region,
        account_id,
    )
    identity = scoped and (name is None or name == match["name"])
    if scoped:
        # Keep the scoped ARN even if the saved name contradicts it, so this record
        # can invalidate another row's claimed assignment for the same function.
        observation = {
            "function_name": name
            if isinstance(name, str) and _NAME.fullmatch(name)
            else match["name"],
            "function_arn": arn,
        }
    elif isinstance(name, str) and _NAME.fullmatch(name):
        observation = {"function_name": name}
    else:
        return None
    role = row.get("Role")
    role_match = _ROLE_ARN.fullmatch(role) if isinstance(role, str) else None
    if (
        identity
        and role_match
        and role_match["partition"] == partition
        and all(char not in role for char in "*?")
    ):
        return {**observation, "assignment": "observed", "role_arn": role}
    return {**observation, "assignment": "unverified"}


def _identifier(pattern: re.Pattern, value: object) -> str | None:
    if isinstance(value, str) and pattern.fullmatch(value) and not any(c in value for c in "*?"):
        return value
    return None


def _scoped_arn(pattern: re.Pattern, value: object, scope: tuple[str, str]) -> str | None:
    if arn := _identifier(pattern, value):
        match = pattern.fullmatch(arn)
        if (match["partition"], match["account"]) == scope:
            return arn
    return None


def _role_identity(row: object, scope: tuple[str, str]) -> tuple[str, str] | None:
    if isinstance(row, Mapping):
        arn = _scoped_arn(_ROLE_ARN, row.get("Arn"), scope)
        role_id = _identifier(_ROLE_ID, row.get("RoleId"))
        if arn and role_id:
            return arn, role_id
    return None


def _profile_bindings(entry: EvidenceEntry, scope: tuple[str, str]) -> ProfileBindings:
    if (
        entry.status is not CollectionStatus.collected
        or "iam:GetAccountAuthorizationDetails" not in entry.api_calls
        or not isinstance(entry.data, Mapping)
    ):
        return {}
    details = entry.data.get("RoleDetailList")
    if not isinstance(details, (list, tuple)):
        return {}
    bindings = defaultdict(set)
    role_ids, role_arns = {}, {}
    for detail in details:
        role = _role_identity(detail, scope)
        if role is None:
            return {}
        role_arn, role_id = role
        if (role_ids.setdefault(role_arn, role_id), role_arns.setdefault(role_id, role_arn)) != (
            role_id,
            role_arn,
        ):
            return {}
        # An omitted optional list supplies no bindings; a present malformed list is invalid.
        profiles = detail.get("InstanceProfileList", ())
        if not isinstance(profiles, (list, tuple)):
            return {}
        for profile in profiles:
            if not isinstance(profile, Mapping):
                return {}
            arn = _scoped_arn(_PROFILE_ARN, profile.get("Arn"), scope)
            profile_id = _identifier(_PROFILE_ID, profile.get("InstanceProfileId"))
            if not arn or not profile_id:
                return {}
            # InstanceProfile.Roles and the enclosing RoleDetail must agree; an
            # inconsistent edge still competes if either of its identifiers matches.
            roles = profile.get("Roles")
            agrees = (
                isinstance(roles, (list, tuple))
                and len(roles) == 1
                and (_role_identity(roles[0], scope) == role)
            )
            binding = (arn, profile_id, role_arn, role_id) if agrees else (arn, profile_id, "", "")
            bindings[arn].add(binding)
            bindings[profile_id].add(binding)
    return bindings


def _resolve_profile(
    bindings: ProfileBindings, arn: str, profile_id: str
) -> tuple[str, str] | None:
    matches = bindings.get(arn, set()) | bindings.get(profile_id, set())
    if len(matches) == 1:
        matched_arn, matched_id, role_arn, role_id = next(iter(matches))
        if (matched_arn, matched_id) == (arn, profile_id) and role_arn:
            return role_arn, role_id
    return None


def _ec2_observation(
    row: object,
    account_id: str,
    bindings: tuple[ProfileBindings, ...],
    resolution: dict,
    *,
    verified_shape: bool,
) -> dict | None:
    if not isinstance(row, Mapping) or not (
        instance_id := _identifier(_INSTANCE_ID, row.get("InstanceId"))
    ):
        return None
    observation = {"instance_id": instance_id, "account_id": account_id, "assignment": "unverified"}
    profile = row.get("IamInstanceProfile")
    if "IamInstanceProfile" in row and profile is None and verified_shape:
        observation["assignment"] = "no_profile"
    if not isinstance(profile, Mapping):
        return observation
    arn = _identifier(_PROFILE_ARN, profile.get("Arn"))
    profile_id = _identifier(_PROFILE_ID, profile.get("Id"))
    if arn or profile_id:
        observation["assignment"] = "role_unresolved"
    if arn:
        observation["profile_arn"] = arn
    if profile_id:
        observation["profile_id"] = profile_id
    if arn and profile_id and bindings:
        role = _resolve_profile(bindings[0], arn, profile_id)
        if role and all(_resolve_profile(other, arn, profile_id) == role for other in bindings[1:]):
            observation.update(assignment="observed", role_arn=role[0], role_resolution=resolution)
    return observation


def _unique_observations(observations: list[dict]) -> Iterator[dict]:
    # Called per service and region. Only stable identifiers can compete for an assignment.
    by_identity = {}
    for row in observations:
        field = "function_arn" if "function_arn" in row else "instance_id"
        if field not in row:
            # Deduplicate identical legacy rows, but never use a name as assignment evidence.
            by_identity.setdefault(("legacy", row["function_name"]), row)
            continue
        identity = (field, row[field])
        if by_identity.setdefault(identity, row) != row:
            conflict = {
                key: row[key]
                for key in (field, "account_id", "key", "region", "snapshot", "collected_at")
                if key in row
            }
            if field == "function_arn":
                conflict["function_name"] = row[field].rsplit(":", 1)[-1]
            by_identity[identity] = {**conflict, "assignment": "conflicting_records"}
    yield from by_identity.values()


def _regional_records(
    inventory: LinkedInventoryEvidence,
    key: str,
    observe: Callable[[object, str, bool], dict | None],
) -> Iterator[dict]:
    for regional in inventory.regions:
        source = {"region": regional.region, "key": key}
        saved = regional.entry
        if saved is not None and inventory.snapshot is not None:
            source.update(snapshot=inventory.snapshot, collected_at=saved.collected_at.isoformat())
        status = regional.status
        observations = []
        if saved is not None and status == "collected":
            data = saved.data
            rows = data.get("resources") if isinstance(data, Mapping) else None
            count = data.get("count") if isinstance(data, Mapping) else None
            if not isinstance(rows, (list, tuple)):
                status = "malformed"
            else:
                verified_shape = type(count) is int and count == len(rows)
                if not verified_shape:
                    status = "malformed"
                elif count == 0:
                    status = "collected_empty"
                for row in rows:
                    observation = observe(row, regional.region, verified_shape)
                    if observation is None:
                        status = "malformed"
                    else:
                        if not verified_shape and observation["assignment"] == "observed":
                            observation["sharing_eligible"] = False
                        observations.append({**source, **observation})
        yield {**source, "status": status}
        yield from _unique_observations(observations)


def _sharing(records: list[dict], ecs_records: list[dict]) -> Iterator[dict]:
    grouped = defaultdict(list)
    for row in records:
        if (
            "snapshot" in row
            and row.get("assignment") == "observed"
            and row.get("sharing_eligible", True)
        ):
            grouped[row["role_arn"]].append(row)
    # ECS resolution has already discarded conflicting task records and deduplicated exact
    # task ARNs in their verified regions. Use only the configured task role's selected value.
    for row in ecs_records:
        if (
            "snapshot" in row
            and row.get("role_type") == "task_role"
            and row.get("status") == "configured"
        ):
            field = (
                "override_role_arn"
                if row["configured_from"] == "task_override"
                else "definition_role_arn"
            )
            grouped[row[field]].append(row)
    for arn, workloads in sorted(grouped.items()):
        tasks = [row for row in workloads if "task_arn" in row]
        states = Counter(row["observed_state"] for row in tasks)
        # Keep two bounded witnesses. In a mixed group, use one from each inventory
        # so the summary page carries an ECS citation as well as a Lambda or EC2 citation.
        sample = workloads[:1] + tasks[:1] if 0 < len(tasks) < len(workloads) else workloads[:2]
        sources = {}
        witnesses = []
        for number, row in enumerate(sample, 1):
            label = f"workload_{number}"
            witnesses.append(row.get("function_arn") or row.get("task_arn") or row["instance_id"])
            sources[label] = {k: row[k] for k in ("key", "region", "snapshot", "collected_at")}
            if "role_resolution" in row:
                sources[f"{label}_role_resolution"] = row["role_resolution"]
            if row.get("configured_from") == "task_definition":
                sources[f"{label}_definition"] = row["sources"]["definition"]
        yield {
            "observation": "role_sharing",
            "role_arn": arn,
            "observed_workloads": len(workloads),
            "running_ecs_tasks": states["RUNNING"],
            "pending_ecs_tasks": states["PENDING"],
            "sharing": "shared among observed workloads"
            if len(workloads) > 1
            else "one observed workload",
            "witnesses": witnesses,
            "sources": sources,
        }


def workload_roles(
    inventory: LinkedInventoryEvidence,
    *,
    account_id: str,
    partition: str,
    ec2_inventory: LinkedInventoryEvidence | None = None,
    authorization: tuple[tuple[EvidenceEntry, str], ...] = (),
    ecs_task_sources: tuple[RegionalCaptureEvidence, ...] = (),
    ecs_definition_sources: tuple[RegionalCaptureEvidence, ...] = (),
) -> dict:
    """Report regional coverage separately from each saved workload observation."""
    records = list(
        _regional_records(
            inventory,
            LAMBDA_KEY,
            lambda row, region, _: _lambda_observation(
                row, region=region, account_id=account_id, partition=partition
            ),
        )
    )
    if ec2_inventory is not None:
        bindings = tuple(
            _profile_bindings(entry, (partition, account_id)) for entry, _ in authorization
        )
        resolution = {}
        if authorization:
            entry, snapshot = authorization[0]
            resolution = {
                "key": entry.key,
                "region": entry.region,
                "snapshot": snapshot,
                "collected_at": entry.collected_at.isoformat(),
            }
        records.extend(
            _regional_records(
                ec2_inventory,
                EC2_KEY,
                lambda row, _, verified_shape: _ec2_observation(
                    row, account_id, bindings, resolution, verified_shape=verified_shape
                ),
            )
        )
    ecs_records = list(
        ecs_task_records(
            ecs_task_sources,
            account_id=account_id,
            partition=partition,
            definition_regions=ecs_definition_sources,
        )
    )
    return {
        "service_coverage": SERVICE_COVERAGE,
        "reason": inventory.reason,
        "records": records,
        "ecs_records": ecs_records,
        "role_groups": list(_sharing(records, ecs_records)),
    }
