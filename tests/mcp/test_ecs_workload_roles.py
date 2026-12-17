from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, read_snapshot_entry
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    NOW,
    call_tool,
    clean_read,
    entry,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_workload_roles import (
    AUTH,
    DENIED,
    EMPTY,
    MISSING,
    OUTSIDE,
    REGION,
    ROLE_ARN,
    authorization,
    function,
    functions,
    instance,
    instances,
    read_roles,
    role_detail,
    save_inventory,
)

KEY = "ecs/tasks"
DEFINITIONS = "ecs/task_definitions"
BASE = "arn:aws:iam::123456789012:role/base"
PLATFORM = "arn:aws:iam::123456789012:role/platform"
APIS = ("ecs:ListClusters", "ecs:DescribeClusters", "ecs:ListTasks", "ecs:DescribeTasks")


def arn(region, resource):
    return f"arn:aws:ecs:{region}:123456789012:{resource}"


def task(region, cluster, i, state):
    return {
        "clusterArn": arn(region, f"cluster/{cluster}"),
        "taskArn": arn(region, f"task/{cluster}/{i:032x}"),
        "taskDefinitionArn": arn(region, "task-definition/jobs:7"),
        "lastStatus": state,
        "overrides": {"taskRoleArn": ROLE_ARN},
    }


def cluster(region, name, tasks=(), detail="collected"):
    return {
        "clusterArn": arn(region, f"cluster/{name}"),
        "cluster_description": "collected",
        "task_listing": "collected",
        "task_detail": detail,
        "tasks": list(tasks),
        "task_gaps": [],
    }


def ecs(region, *clusters, status=CollectionStatus.collected, when=NOW):
    data = (
        {"cluster_listing": "collected", "clusters": list(clusters)}
        if status == "collected"
        else None
    )
    return entry(KEY, region, data, status).model_copy(
        update={"api_calls": APIS, "collected_at": when}
    )


def test_5_7_reads_bounded_ecs_observations_and_independent_coverage(tmp_path):
    project = make_project(regions=(REGION, EMPTY, DENIED, MISSING))
    directory = create_project(project, base=tmp_path)
    started = NOW - timedelta(hours=1)
    linked = save_full_snapshot(
        directory,
        project.model_copy(update={"regions": (*project.regions, OUTSIDE)}),
        [
            functions(REGION, function(REGION, "lambda-visible")),
            instances(REGION, instance(1)),
            ecs(MISSING, cluster(MISSING, "not-full")),
        ],
        kind="inventory",
        started_at=started,
    )
    tasks = [task(REGION, "current", i, "RUNNING" if i % 2 else "PENDING") for i in range(30)]
    stopped = task(REGION, "current", 100, "STOPPED")
    full = save_full_snapshot(
        directory,
        project,
        [
            ecs(
                REGION,
                cluster(REGION, "current", [*tasks, tasks[0], stopped], "partial"),
                cluster(REGION, "empty"),
            ),
            ecs(EMPTY),
            ecs(DENIED, status=CollectionStatus.access_denied),
            entry(AUTH, "global", {}),
        ],
        inventory_snapshot=linked,
    )
    later = NOW + timedelta(hours=1)
    unrelated = save_full_snapshot(
        directory,
        project,
        [ecs(MISSING, cluster(MISSING, "unrelated"), when=later)],
        kind="complement",
        parent=linked,
        started_at=later,
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    (directory / "snapshots" / full / "evidence" / AUTH / "global.json").write_text("{")
    before = (directory / "logbook.jsonl").read_bytes()
    body, records, tokens = read_roles(tmp_path, project.slug)
    assert "lambda-visible" in body and instance(1)["InstanceId"] in body
    observations = [r for r in records if r.get("observation") == "ecs_task"]
    assert {r["task_arn"]: r["observed_state"] for r in observations} == {
        t["taskArn"]: t["lastStatus"] for t in tasks
    }
    assert len(observations) == len(tasks)
    assert all(r["task_definition_arn"] == tasks[0]["taskDefinitionArn"] for r in observations)
    assert all(r["snapshot"] == full and r["collected_at"] == NOW.isoformat() for r in observations)
    assert all("assignment" not in r and "role_arn" not in r for r in observations)
    (sharing,) = [r for r in records if r.get("observation") == "role_sharing"]
    assert sharing["role_arn"] == ROLE_ARN and sharing["observed_workloads"] == 31
    assert (sharing["running_ecs_tasks"], sharing["pending_ecs_tasks"]) == (15, 15)
    assert "ECS task execution roles do not count" in body and "not services" in body
    assert {r["region"]: r["status"] for r in records if r.get("observation") == "ecs_region"} == {
        REGION: "partial",
        EMPTY: "collected_empty",
        DENIED: "access_denied",
        MISSING: "not_collected",
    }
    assert all(s not in body for s in (stopped["taskArn"], "not-full", "unrelated", OUTSIDE))
    assert not any(unrelated in token for token in tokens)
    for region in (REGION, EMPTY, DENIED):
        assert f"[[evidence:{full}/{KEY}@{region}]]" in tokens
        assert (
            read_snapshot_entry(
                directory, SnapshotCitation(snapshot=full, key=KEY, region=region)
            ).region
            == region
        )
    assert (directory / "logbook.jsonl").read_bytes() == before


def test_5_7_reads_only_scoped_retry_sources_and_reports_old_snapshot_gap(tmp_path):
    project = make_project(regions=(REGION, MISSING))
    directory = create_project(project, base=tmp_path)
    full = save_full_snapshot(
        directory,
        project,
        [
            ecs(REGION, status=CollectionStatus.access_denied),
            entry(DEFINITIONS, REGION, None, CollectionStatus.access_denied),
        ],
    )
    later = NOW + timedelta(hours=1)
    saved_task = task(REGION, "retry", 1, "PENDING")
    ref = saved_task["taskDefinitionArn"]
    retry = save_full_snapshot(
        directory,
        project,
        [
            ecs(REGION, cluster(REGION, "retry", [saved_task]), when=later),
            ecs(
                OUTSIDE,
                cluster(OUTSIDE, "outside", [task(OUTSIDE, "outside", 1, "RUNNING")]),
                when=later,
            ),
            definitions(
                REGION,
                definition(ref, executionRoleArn=PLATFORM),
                when=later + timedelta(seconds=1),
            ),
        ],
        kind="complement",
        parent=full,
        started_at=later,
    )
    outside_retry = save_full_snapshot(
        directory,
        project,
        [
            definitions(
                REGION, definition(ref, executionRoleArn=BASE), when=later + timedelta(minutes=1)
            )
        ],
        kind="complement",
        parent=retry,
        started_at=later + timedelta(minutes=1),
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    body, records, tokens = read_roles(tmp_path, project.slug)
    assert "not_collected" in body and OUTSIDE not in body
    assert f"[[evidence:{retry}/{KEY}@{REGION}]]" in tokens
    assert f"[[evidence:{retry}/{DEFINITIONS}@{REGION}]]" in tokens
    assert not any(outside_retry in token for token in tokens)
    (sharing,) = [r for r in records if r.get("observation") == "role_sharing"]
    assert sharing["role_arn"] == ROLE_ARN and sharing["observed_workloads"] == 1
    assert (sharing["running_ecs_tasks"], sharing["pending_ecs_tasks"]) == (0, 1)
    (platform,) = [r for r in records if r.get("role_type") == "execution_role"]
    assert platform["configured_from"] == "task_definition"
    assert platform["definition_role_arn"] == PLATFORM
    assert (
        platform["sources"]["definition"]["collected_at"]
        == (later + timedelta(seconds=1)).isoformat()
    )
    assert any(
        r.get("task_arn") == saved_task["taskArn"] and r["collected_at"] == later.isoformat()
        for r in records
    )
    save_full_snapshot(directory, project, [], started_at=later + timedelta(hours=1))
    _, records, tokens = read_roles(tmp_path, project.slug)
    assert {r["status"] for r in records if r.get("observation") == "ecs_region"} == {
        "not_collected"
    }
    assert not tokens


def definitions(region, *rows, when=NOW):
    return entry(DEFINITIONS, region, {"definitions": list(rows)}).model_copy(
        update={"api_calls": ("ecs:DescribeTaskDefinition",), "collected_at": when}
    )


def definition(ref, *, actual=None, status="collected", complete=True, **roles):
    return {
        "requestedArn": ref,
        "status": status,
        "definition": {"taskDefinitionArn": actual or ref, "roleFieldsComplete": complete, **roles},
    }


def test_5_7_resolves_each_role_with_separate_sources_and_shares_only_task_roles(tmp_path):
    project = make_project(regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    overrides = (
        {"taskRoleArn": ROLE_ARN},
        {"executionRoleArn": PLATFORM},
        {},
        {"executionRoleArn": None},
        {"taskRoleArn": ROLE_ARN},
        {},
        None,
        {},
        {},
        {"taskRoleArn": "arn:aws:iam::000000000000:role/wrong-scope"},
        None,
        {"taskRoleArn": ROLE_ARN},
    )
    tasks, refs = [], []
    for i, values in enumerate(overrides):
        ref = arn(REGION, f"task-definition/jobs:{i + 1}")
        observed = dict(task(REGION, "current", i, "PENDING"), taskDefinitionArn=ref)
        if i == 11:
            observed["taskDefinitionArn"] = arn(OUTSIDE, "task-definition/jobs:12")
        if i == 6:
            del observed["overrides"]
        else:
            observed["overrides"] = values
        tasks.append(observed)
        refs.append(ref)
    date = NOW + timedelta(seconds=1)
    exact = definition(refs[0], taskRoleArn=BASE, executionRoleArn=PLATFORM)
    full = save_full_snapshot(
        directory,
        project,
        [
            ecs(REGION, cluster(REGION, "current", tasks, "partial")),
            definitions(
                REGION,
                exact,
                {"requestedArn": refs[1], "status": "access_denied"},
                definition(refs[2]),
                definition(refs[3], taskRoleArn=BASE, executionRoleArn=PLATFORM),
                definition(refs[4], actual=refs[0], executionRoleArn=PLATFORM),
                definition(refs[5], status="partial", complete=False, taskRoleArn=BASE),
                definition(refs[6], taskRoleArn=BASE),
                definition(refs[7], actual=arn(OUTSIDE, "task-definition/jobs:8")),
                definition(refs[8], status="partial", executionRoleArn=None),
                definition(refs[9], taskRoleArn=BASE),
                definition(refs[10], taskRoleArn=BASE),
                definition(refs[11], taskRoleArn=BASE),
                definition(arn(REGION, "task-definition/unrelated:1"), taskRoleArn=BASE),
                when=date,
            ),
        ],
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    before = (directory / "logbook.jsonl").read_bytes()
    body, records, tokens = read_roles(tmp_path, project.slug)
    by_role = {
        (r["task_arn"], r["role_type"]): r for r in records if r.get("observation") == "ecs_role"
    }
    assert len(by_role) == 2 * len(tasks)

    def role(i, kind="task_role"):
        result = by_role[tasks[i]["taskArn"], kind]
        assert result["collected_at"] == NOW.isoformat()
        assert result["sources"]["definition"]["collected_at"] == date.isoformat()
        assert result["task_definition_arn"] == refs[i]
        return result

    assert role(0)["configured_from"] == "task_override"
    assert role(0)["definition_role_arn"] == BASE
    assert role(0)["override_role_arn"] == ROLE_ARN
    assert role(0, "execution_role")["configured_from"] == "task_definition"
    assert role(0, "execution_role")["definition_role_arn"] == PLATFORM
    assert role(1)["status"] == "unresolved" and role(1)["definition_status"] == "access_denied"
    assert role(1, "execution_role")["configured_from"] == "task_override"
    assert role(2)["status"] == role(2, "execution_role")["status"] == "no_role_configured"
    assert role(3)["configured_from"] == "task_definition"
    assert role(3, "execution_role")["status"] == "unresolved"
    assert role(3, "execution_role")["definition_role_arn"] == PLATFORM
    assert role(4)["configured_from"] == "task_override"
    assert role(4, "execution_role")["definition_status"] == "revision_mismatch"
    assert role(5)["configured_from"] == "task_definition"
    assert role(5, "execution_role")["status"] == "unresolved"
    assert role(6)["status"] == role(6, "execution_role")["status"] == "unresolved"
    assert role(7)["status"] == "unresolved" and role(7)["definition_status"] == "scope_mismatch"
    assert role(8)["status"] == "no_role_configured"
    assert role(8, "execution_role")["status"] == "unresolved"
    assert role(9)["status"] == "unresolved" and role(9)["override_status"] == "invalid"
    assert role(10)["status"] == "unresolved" and role(10)["override_status"] == "invalid"
    assert role(10)["definition_role_arn"] == BASE
    wrong_scope = by_role[tasks[11]["taskArn"], "task_role"]
    assert wrong_scope["configured_from"] == "task_override"
    assert wrong_scope["definition_status"] == "invalid_reference" and "sources" not in wrong_scope
    assert by_role[tasks[11]["taskArn"], "execution_role"]["status"] == "unresolved"
    assert "task-definition/unrelated:1" not in body
    groups = {r["role_arn"]: r for r in records if r.get("observation") == "role_sharing"}
    assert {role: group["observed_workloads"] for role, group in groups.items()} == {
        ROLE_ARN: 3,
        BASE: 2,
    }
    for role, group in groups.items():
        assert group["running_ecs_tasks"] == 0
        assert group["pending_ecs_tasks"] == group["observed_workloads"]
        assert any(
            r.get("observation") == "role_context"
            and r["role_arn"] == role
            and r["context"] == "unavailable"
            for r in records
        )
    assert not any(r.get("role_arn") == PLATFORM for r in records)
    assert f"[[evidence:{full}/{KEY}@{REGION}]]" in tokens
    assert f"[[evidence:{full}/{DEFINITIONS}@{REGION}]]" in tokens
    assert (
        read_snapshot_entry(
            directory, SnapshotCitation(snapshot=full, key=DEFINITIONS, region=REGION)
        ).collected_at
        == date
    )
    assert (directory / "logbook.jsonl").read_bytes() == before


@pytest.mark.parametrize("corrupt", [False, True])
def test_5_7_valid_override_survives_absent_or_unverified_definition_source(tmp_path, corrupt):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    observed = task(REGION, "current", 1, "RUNNING")
    saved = [definitions(REGION, definition(observed["taskDefinitionArn"]))] if corrupt else []
    full = save_full_snapshot(
        directory, project, [ecs(REGION, cluster(REGION, "current", [observed])), *saved]
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    if corrupt:
        (directory / "snapshots" / full / "evidence" / DEFINITIONS / f"{REGION}.json").write_text(
            "{"
        )
    _, records, tokens = read_roles(tmp_path, project.slug)
    roles = {r["role_type"]: r for r in records if r.get("observation") == "ecs_role"}
    assert roles["task_role"]["configured_from"] == "task_override"
    assert roles["execution_role"]["status"] == "unresolved"
    assert roles["execution_role"]["definition_status"] == (
        "unverified_source" if corrupt else "not_collected"
    )
    (sharing,) = [r for r in records if r.get("observation") == "role_sharing"]
    assert sharing["role_arn"] == ROLE_ARN and sharing["observed_workloads"] == 1
    assert (sharing["running_ecs_tasks"], sharing["pending_ecs_tasks"]) == (1, 0)
    assert tokens == {f"[[evidence:{full}/{KEY}@{REGION}]]"}


@pytest.mark.parametrize("linked_inventory", [True, False])
def test_5_7_shares_exact_task_role_arns_across_regions_and_reuses_iam(tmp_path, linked_inventory):
    project = make_project(regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    link = (
        save_inventory(
            directory,
            project,
            functions(EMPTY, function(EMPTY, "configured")),
            instances(EMPTY, instance(1)),
        )
        if linked_inventory
        else None
    )
    # Same role name in a different path must not pick up the verified IAM declarations.
    lookalike = ROLE_ARN.replace("jobs/", "other/")
    running = dict(task(REGION, "running", 1, "RUNNING"), overrides={})
    pending = task(EMPTY, "pending", 1, "PENDING")
    conflict = task(EMPTY, "pending", 2, "RUNNING")
    execution_only = dict(
        task(EMPTY, "pending", 3, "RUNNING"), overrides={"executionRoleArn": ROLE_ARN}
    )
    similar = dict(task(EMPTY, "pending", 4, "RUNNING"), overrides={"taskRoleArn": lookalike})
    definition_at = NOW + timedelta(milliseconds=100)
    iam_at = NOW + timedelta(milliseconds=200)
    iam = authorization(
        {
            **role_detail(),
            "RolePolicyList": [
                {
                    "PolicyName": "Describe",
                    "PolicyDocument": {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "ecs:DescribeTasks",
                            "Resource": "*",
                        },
                    },
                }
            ],
        }
    ).model_copy(update={"collected_at": iam_at})
    full = save_full_snapshot(
        directory,
        project,
        [
            ecs(REGION, cluster(REGION, "running", [running, running])),
            ecs(
                EMPTY,
                cluster(
                    EMPTY,
                    "pending",
                    [
                        pending,
                        pending,
                        conflict,
                        dict(conflict, lastStatus="PENDING"),
                        execution_only,
                        similar,
                    ],
                ),
            ),
            definitions(
                REGION,
                definition(running["taskDefinitionArn"], taskRoleArn=ROLE_ARN),
                when=definition_at,
            ),
            definitions(
                EMPTY, {"requestedArn": pending["taskDefinitionArn"], "status": "access_denied"}
            ),
            iam,
        ],
        inventory_snapshot=link,
    )
    before = (directory / "logbook.jsonl").read_bytes()

    body, records, tokens = read_roles(tmp_path, project.slug)

    groups = {r["role_arn"]: r for r in records if r.get("observation") == "role_sharing"}
    assert set(groups) == {ROLE_ARN, lookalike}
    group = groups[ROLE_ARN]
    assert group["observed_workloads"] == (4 if linked_inventory else 2)
    assert (group["running_ecs_tasks"], group["pending_ecs_tasks"]) == (1, 1)
    assert group["sharing"] == "shared among observed workloads"
    assert groups[lookalike]["observed_workloads"] == 1
    assert "does not establish exclusive use" in body
    if not linked_inventory:
        assert "No inventory is linked to the current full snapshot" in body
    assert conflict["taskArn"] not in body
    assignments = {
        r["task_arn"]: r
        for r in records
        if r.get("role_type") == "task_role" and r["status"] == "configured"
    }
    assert set(assignments) == {running["taskArn"], pending["taskArn"], similar["taskArn"]}
    assert assignments[running["taskArn"]]["observed_state"] == "RUNNING"
    assert assignments[running["taskArn"]]["definition_role_arn"] == ROLE_ARN
    assert assignments[pending["taskArn"]]["observed_state"] == "PENDING"
    assert assignments[pending["taskArn"]]["override_role_arn"] == ROLE_ARN
    assert all(r["collected_at"] == NOW.isoformat() for r in assignments.values())
    assert running["taskArn"] in group["witnesses"]
    assert any(
        s["key"] == DEFINITIONS and s["collected_at"] == definition_at.isoformat()
        for s in group["sources"].values()
    )
    (execution,) = [
        r
        for r in records
        if r.get("task_arn") == execution_only["taskArn"] and r.get("role_type") == "execution_role"
    ]
    assert execution["status"] == "configured" and execution["override_role_arn"] == ROLE_ARN
    (policy,) = [r for r in records if r.get("point") == "5.2"]
    assert (policy["role_arn"], policy["policy"], policy["document_status"]) == (
        ROLE_ARN,
        "Describe",
        "readable",
    )
    assert policy["sources"]["assignment"]["collected_at"] == iam_at.isoformat()
    assert any(
        r.get("role_arn") == lookalike and r.get("context") == "unavailable" for r in records
    )
    assert {
        f"[[evidence:{full}/{key}@{region}]]"
        for key, region in ((KEY, REGION), (KEY, EMPTY), (DEFINITIONS, REGION), (AUTH, "global"))
    } <= tokens
    assert (directory / "logbook.jsonl").read_bytes() == before


def test_5_9_declares_ecs_gap_on_page_one_in_spanish(tmp_path):
    project = make_project(regions=(REGION,)).model_copy(update={"language": "es"})
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, [entry(AUTH, "global", {})])
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    first = call_tool(tmp_path, project.slug, "phase_facts", item_id="5.9", page=1)
    assert "Roles de tarea ECS" in first
    assert "not_collected" in first


def test_5_9_reads_saved_ecs_roles_and_declares_missing_definition_coverage(tmp_path):
    project = make_project(regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    ref = arn(REGION, "task-definition/jobs:7")
    save_full_snapshot(
        directory,
        project,
        [
            ecs(REGION, cluster(REGION, "current", [task(REGION, "current", 1, "RUNNING")])),
            ecs(EMPTY),
            definitions(REGION, definition(ref, taskRoleArn=BASE, executionRoleArn=PLATFORM)),
            entry(AUTH, "global", {}),
        ],
    )
    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    first = clean_read(
        call_tool(tmp_path, project.slug, "phase_facts", item_id="5.9", page=1, detail=True)
    )
    assert "ECS task roles" in first
    assert "not_collected" in first
    assert "[[evidence:" in first
    total = int(first.splitlines()[0].rsplit(" ", 1)[1])
    pages = [
        clean_read(
            call_tool(tmp_path, project.slug, "phase_facts", item_id="5.9", page=n, detail=True)
        )
        for n in range(2, total + 1)
    ]
    assert any(BASE in page and ref in page and "[[evidence:" in page for page in pages)
    assert all(PLATFORM not in page for page in pages)
