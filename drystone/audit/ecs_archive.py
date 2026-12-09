"""Field allowlist for ECS task evidence, shared by collection and the raw recorder."""

import re
from collections.abc import Mapping

ECS_TASKS_KEY = "ecs/tasks"
ECS_DEFINITIONS_KEY = "ecs/task_definitions"
DESCRIBE_DEFINITION = "DescribeTaskDefinition"
ECS_DEFINITION_ACTION = f"ecs:{DESCRIBE_DEFINITION}"
ECS_TASK_ACTIONS = (
    "ecs:ListClusters",
    "ecs:DescribeClusters",
    "ecs:ListTasks",
    "ecs:DescribeTasks",
)
OBSERVED_STATES = frozenset({"RUNNING", "PENDING"})
_TASK_STATES = OBSERVED_STATES | {
    "PROVISIONING",
    "ACTIVATING",
    "DEACTIVATING",
    "STOPPING",
    "DEPROVISIONING",
    "STOPPED",
    "DELETED",
}
_ECS = r"arn:(aws(?:-us-gov|-cn)?):ecs:([a-z0-9-]{1,32}):([0-9]{12}):"
_NAME = r"[A-Za-z0-9_-]{1,255}"
_CONTAINER_NAME = re.compile(_NAME)
CLUSTER_ARN = re.compile(_ECS + rf"cluster/({_NAME})")
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
TASK_ARN = re.compile(_ECS + rf"task/(?:(?P<cluster>{_NAME})/)?(?:[0-9a-f]{{32}}|{_UUID})")
DEFINITION_ARN = re.compile(_ECS + rf"task-definition/{_NAME}:[1-9][0-9]{{0,18}}")
_ROLE_ARN = re.compile(
    r"arn:aws(?:-us-gov|-cn)?:iam::[0-9]{12}:role/(?:[!-~]{1,510}/)?[A-Za-z0-9_+=,.@-]{1,64}"
)
_REQUEST_ID = re.compile(_UUID, re.IGNORECASE)
_ROLE_FIELDS = ("taskRoleArn", "executionRoleArn")
TASK_MODES = {
    "networkMode": ("bridge", "host", "awsvpc", "none"),
    "pidMode": ("host", "task"),
    "ipcMode": ("host", "task", "none"),
}
_DENIAL_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "ACCESS_DENIED",
}
_ERROR_CODES = _DENIAL_CODES | {
    "ClientException",
    "ServerException",
    "InvalidParameterException",
    "ClusterNotFoundException",
    "OptInRequired",
    "SubscriptionRequiredException",
    "ThrottlingException",
    "Throttling",
    "ExpiredTokenException",
    "EndpointConnectionError",
    "ConnectionClosedError",
    "ReadTimeoutError",
    "ConnectTimeoutError",
}
_FAILURE_REASONS = _DENIAL_CODES | {"MISSING", "INACTIVE", "AGENT", "ACCESS DENIED"}


def aws_error_code(value):
    return value if isinstance(value, str) and value in _ERROR_CODES else "EcsRequestFailed"


def failure_status(reason):
    return "access_denied" if reason in _DENIAL_CODES or reason == "ACCESS DENIED" else "error"


def _matches(pattern, value):
    return pattern.fullmatch(value) if isinstance(value, str) else None


def scoped_arn(pattern, value, scope):
    match = _matches(pattern, value)
    return bool(match and match.groups()[:3] == scope)


def task_in_cluster(task, cluster):
    match = _matches(TASK_ARN, task)
    cluster_match = _matches(CLUSTER_ARN, cluster)
    return bool(
        match
        and cluster_match
        and match.groups()[:3] == cluster_match.groups()[:3]
        and match["cluster"] in (None, cluster_match[4])
    )


def _role_arn(value):
    return value if _matches(_ROLE_ARN, value) and not any(c in value for c in "*?") else None


def scoped_role_arn(value, scope):
    partition, _, account = scope
    return (
        _role_arn(value)
        if isinstance(value, str) and value.startswith(f"arn:{partition}:iam::{account}:role/")
        else None
    )


def task_evidence(row):
    if not isinstance(row, Mapping):
        return {}
    evidence = {
        key: row[key]
        for key, pattern in (("clusterArn", CLUSTER_ARN), ("taskArn", TASK_ARN))
        if _matches(pattern, row.get(key))
    }
    state = row.get("lastStatus")
    if isinstance(state, str) and state in _TASK_STATES:
        evidence["lastStatus"] = state
    # Non-current rows are retained in archives only as witnesses to state filtering.
    if evidence.get("lastStatus") in OBSERVED_STATES:
        task = _matches(TASK_ARN, evidence.get("taskArn"))
        if "taskDefinitionArn" in row:
            ref = row["taskDefinitionArn"]
            evidence["taskDefinitionArn"] = (
                ref if task and scoped_arn(DEFINITION_ARN, ref, task.groups()[:3]) else None
            )
        overrides = row.get("overrides")
        if isinstance(overrides, Mapping):
            # Null marks a present but invalid field, not a verified absence.
            evidence["overrides"] = {
                key: scoped_role_arn(overrides[key], task.groups()[:3]) if task else None
                for key in _ROLE_FIELDS
                if key in overrides
            }
        elif "overrides" in row:
            evidence["overrides"] = None
    return evidence


def complete_task(row):
    overrides = row.get("overrides")
    return (
        bool(row.get("taskDefinitionArn"))
        and isinstance(overrides, Mapping)
        and (None not in overrides.values())
    )


def _definition_evidence(row):
    # A bare revision/role projection can be useful, but does not establish
    # that omitted fields were actually absent from a normal Describe result.
    containers = row.get("containerDefinitions")
    evidence = {
        "roleFieldsComplete": bool(
            isinstance(containers, (list, tuple))
            and containers
            and all(isinstance(container, Mapping) and container for container in containers)
        )
    }
    if _matches(DEFINITION_ARN, row.get("taskDefinitionArn")):
        evidence["taskDefinitionArn"] = row["taskDefinitionArn"]
    evidence.update({key: _role_arn(row[key]) for key in _ROLE_FIELDS if key in row})
    evidence.update(_container_settings(row, containers))
    return evidence


def _container_settings(row, containers):
    modes = {key: row[key] for key, values in TASK_MODES.items() if row.get(key) in values}
    if not isinstance(containers, (list, tuple)) or not containers:
        return modes
    records = []
    complete = all(key not in row or key in modes for key in TASK_MODES)
    observed = False
    for container in containers:
        safe = {}
        if isinstance(container, Mapping):
            image = container.get("image")
            if isinstance(image, str) and image.isprintable():
                safe["image"] = image
            if type(container.get("privileged")) is bool:
                safe["privileged"] = container["privileged"]
            # Keep only ordinal identity. The name witnesses a container even when
            # AWS omitted the settings, but is not part of this archive's field list.
            identifiable = bool(safe or _matches(_CONTAINER_NAME, container.get("name")))
            observed |= identifiable
            complete &= identifiable and ("privileged" not in container or "privileged" in safe)
        else:
            complete = False
        records.append(safe)
    if observed:
        # Distinguish legitimately absent optional switches (AWS defaults) from
        # old projections and wrongly typed values. Never invent values on disk.
        modes.update(containerDefinitions=records, securityFieldsComplete=complete)
    return modes


def definition_identity_status(requested, definition):
    expected = _matches(DEFINITION_ARN, requested)
    actual = _matches(DEFINITION_ARN, definition.get("taskDefinitionArn"))
    if not expected or not actual:
        return "malformed"
    if actual.groups()[:3] != expected.groups()[:3]:
        return "scope_mismatch"
    return "exact" if expected[0] == actual[0] else "revision_mismatch"


def definition_read_status(requested, definition):
    identity = definition_identity_status(requested, definition)
    if identity != "exact":
        return identity
    scope = DEFINITION_ARN.fullmatch(requested).groups()[:3]
    if definition.get("roleFieldsComplete") is not True or any(
        not scoped_role_arn(definition[key], scope) for key in _ROLE_FIELDS if key in definition
    ):
        return "partial"
    return "collected"


def _arn_list(mapping, key, pattern):
    value = mapping.get(key)
    if not isinstance(value, (list, tuple)):
        return {}
    return {key: [arn for arn in value if _matches(pattern, arn)]}


def _failure_evidence(row, pattern):
    if not isinstance(row, Mapping):
        return {}
    reason = row.get("reason")
    evidence = {
        "reason": reason if isinstance(reason, str) and reason in _FAILURE_REASONS else "UNKNOWN"
    }
    if _matches(pattern, row.get("arn")):
        evidence["arn"] = row["arn"]
    return evidence


def archive_params(operation, params):
    params = params or {}
    if operation == DESCRIBE_DEFINITION:
        ref = params.get("taskDefinition")
        return {"taskDefinition": ref} if _matches(DEFINITION_ARN, ref) else {}
    if operation == "DescribeClusters":
        return _arn_list(params, "clusters", CLUSTER_ARN)
    result = {}
    if operation in ("ListTasks", "DescribeTasks") and _matches(CLUSTER_ARN, params.get("cluster")):
        result["cluster"] = params["cluster"]
    if operation == "DescribeTasks":
        result.update(_arn_list(params, "tasks", TASK_ARN))
    if operation == "ListTasks" and params.get("desiredStatus") in ("RUNNING", "STOPPED"):
        result["desiredStatus"] = params["desiredStatus"]
    return result


def archive_response(operation, response):
    if response is None:
        return None
    if not isinstance(response, Mapping):
        return {}
    if operation in ("ListClusters", "ListTasks"):
        key, pattern = (
            ("clusterArns", CLUSTER_ARN) if operation == "ListClusters" else ("taskArns", TASK_ARN)
        )
        return {**_arn_list(response, key, pattern), "hasNextPage": bool(response.get("nextToken"))}
    if operation == DESCRIBE_DEFINITION:
        row = response.get("taskDefinition")
        return {"taskDefinition": _definition_evidence(row)} if isinstance(row, Mapping) else {}
    if operation not in ("DescribeClusters", "DescribeTasks"):
        return {}
    key, pattern = (
        ("clusters", CLUSTER_ARN) if operation == "DescribeClusters" else ("tasks", TASK_ARN)
    )
    result = {}
    if isinstance(rows := response.get(key), (list, tuple)):
        result[key] = [
            task_evidence(row)
            if key == "tasks"
            else {"clusterArn": row["clusterArn"]}
            if isinstance(row, Mapping) and _matches(CLUSTER_ARN, row.get("clusterArn"))
            else {}
            for row in rows
        ]
    if isinstance(failures := response.get("failures"), (list, tuple)):
        result["failures"] = [_failure_evidence(row, pattern) for row in failures]
    return result


def archive_metadata(metadata):
    metadata = metadata or {}
    result = {
        key: metadata[key]
        for key in ("HTTPStatusCode", "RetryAttempts")
        if type(metadata.get(key)) is int
    }
    if _matches(_REQUEST_ID, metadata.get("RequestId")):
        result["RequestId"] = metadata["RequestId"]
    return result
