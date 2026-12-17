from datetime import timedelta

import pytest

from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_ecs_workload_roles import (
    DEFINITIONS,
    PLATFORM,
    arn,
    cluster,
    definition,
    definitions,
    ecs,
    task,
)
from tests.mcp.test_ecs_workload_roles import (
    KEY as TASKS,
)
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot, unalias
from tests.mcp.test_workload_inventory import data_rows, pages
from tests.mcp.test_workload_roles import (
    AUTH,
    EC2,
    EMPTY,
    REGION,
    ROLE_ARN,
    authorization,
    function,
    functions,
    instance,
    instances,
    read_roles,
    role_detail,
)
from tests.mcp.test_workload_roles import (
    KEY as LAMBDA,
)


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_3_pages_cited_role_assignments_from_5_7(tmp_path, language):
    es = language == "es"
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    twins = [function(REGION, name, "a-twins") for name in ("twin-a", "twin-b")]
    mixed = function(REGION, "mixed-function")
    solo = function(REGION, "solo-function", "z-solo")
    resolved = dict(instance(1), State={"Name": "stopped"})
    unresolved = instance(2, arn="arn:aws:iam::123456789012:instance-profile/unknown")
    linked = save_full_snapshot(
        directory,
        project,
        [
            functions(REGION, *twins, mixed, solo, {"FunctionName": "legacy-function"}),
            instances(EMPTY, resolved, unresolved),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    tasks = [task(EMPTY, "active", i, "RUNNING") for i in range(24)]
    # The task without an override uses the role from its exact definition.
    fallback = dict(task(EMPTY, "active", 24, "PENDING"), overrides={})
    unknown_task = dict(
        task(EMPTY, "active", 25, "PENDING"),
        overrides={},
        taskDefinitionArn=arn(EMPTY, "task-definition/not-observed:2"),
    )
    stopped = task(EMPTY, "active", 26, "STOPPED")
    full = save_full_snapshot(
        directory,
        project,
        [
            functions(REGION, function(REGION, "not-linked")),
            authorization(role_detail()),
            ecs(EMPTY, cluster(EMPTY, "active", [*tasks, fallback, unknown_task, stopped])),
            definitions(
                EMPTY,
                definition(
                    fallback["taskDefinitionArn"], taskRoleArn=ROLE_ARN, executionRoleArn=PLATFORM
                ),
            ),
        ],
        inventory_snapshot=linked,
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = read_call(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return read_call(server, "phase_facts", item_id="6.3", **kwargs)

    report = pages(read)
    first, detail = report[0], "\n".join(report[1:])
    assert len(report) >= 3
    title = "Identidad de cada carga de trabajo" if es else "Identity of each workload"
    summary = (
        "Resumen: 30 cargas de trabajo con rol, 3 roles distintos, 2 roles compartidos"
        if es
        else "Summary: 30 workloads with a role, 3 distinct roles, 2 shared roles"
    )
    assert summary in first
    assert ("Filtros: region, role" if es else "Filters: region, role") in first
    assert title in script and title in first
    assert all(
        ("roles compartidos de 5.7" if es else "role sharing from 5.7") in output
        and ("permisos efectivos" if es else "effective permissions") in output
        for output in (first, script.split("6.3 |", 1)[1].split("6.4 |", 1)[0])
    )
    assert "twin-a" in first and fallback["taskArn"] not in first
    assert all(value not in detail for value in ("not-linked", PLATFORM, stopped["taskArn"]))

    role_label, lambda_label, ec2_label, task_label = (
        ("Rol", "Función Lambda", "Instancia EC2", "Tarea ECS")
        if es
        else ("Role", "Lambda function", "EC2 instance", "ECS task")
    )
    groups = {row.split(" | ")[1]: row for row in data_rows(detail, role_label)}
    assert set(groups) == {twins[0]["Role"], ROLE_ARN, solo["Role"]}
    for value in (twins[0]["Role"], ROLE_ARN):
        assert (
            "compartido por las cargas observadas" if es else "shared among observed workloads"
        ) in groups[value]
    assert ("una carga observada" if es else "one observed workload") in groups[solo["Role"]]
    assert all("[[evidence:" in row for row in groups.values())

    def cite(snapshot, key, region):
        return f"[[evidence:{snapshot}/{key}@{region}]]"

    def assignments(text):
        return {
            (region, name): value
            for label in (lambda_label, ec2_label, task_label)
            for row in data_rows(text, label)
            for _, region, _, name, value, *_ in [row.split(" | ")]
            if value.startswith("arn:")
        }

    _, base, _ = read_roles(tmp_path, project.slug, detail=True)
    expected = {}
    for row in base:
        if row.get("assignment") == "observed":
            expected[row["region"], row.get("function_name") or row["instance_id"]] = row[
                "role_arn"
            ]
        if row.get("role_type") == "task_role" and row["status"] == "configured":
            field = (
                "override_role_arn"
                if row["configured_from"] == "task_override"
                else "definition_role_arn"
            )
            expected[row["region"], row["task_arn"]] = row[field]
    assert assignments(detail) == expected and len(expected) == 30
    assert (
        sum(len(data_rows(detail, label)) for label in (lambda_label, ec2_label, task_label)) == 33
    )
    assert all(cite(linked, LAMBDA, REGION) in row for row in data_rows(detail, lambda_label))
    ec2_rows = data_rows(detail, ec2_label)
    assert any(
        resolved["InstanceId"] in row
        and ("detenida" if es else "stopped") in row
        and cite(linked, EC2, EMPTY) in row
        and cite(full, AUTH, "global") in row
        for row in ec2_rows
    )
    assert any(unresolved["InstanceId"] in row and "role_unresolved" in row for row in ec2_rows)
    assert any(
        "legacy-function" in row and "unverified" in row for row in data_rows(detail, lambda_label)
    )
    task_rows = data_rows(detail, task_label)
    assert all(cite(full, TASKS, EMPTY) in row for row in task_rows)
    (fallback_row,) = [row for row in task_rows if fallback["taskArn"] in row]
    assert ("pendiente" if es else "pending") in fallback_row
    assert cite(full, DEFINITIONS, EMPTY) in fallback_row
    assert any(
        unknown_task["taskArn"] in row and "unresolved" in row and "not_observed" in row
        for row in task_rows
    )

    filtered = pages(read, region=REGION, role=ROLE_ARN)
    assert ("1 carga" if es else "1 workload") in filtered[0]
    assert ("0 roles compartidos" if es else "0 shared roles") in filtered[0]
    assert assignments("\n".join(filtered[1:])) == {(REGION, "mixed-function"): ROLE_ARN}
    assert not assignments("\n".join(pages(read, role=ROLE_ARN.rsplit("/", 1)[-1])))
    assert not assignments("\n".join(pages(read, region=REGION.rsplit("-", 1)[0])))
    assert all(cite(linked, EC2, EMPTY) not in page for page in filtered)


def test_6_3_does_not_infer_assignments_from_an_unlinked_legacy_snapshot(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, [functions(REGION, function(REGION, "full-only"))])
    server = build_server(project.slug, base=tmp_path)
    report = pages(lambda **args: read_call(server, "phase_facts", item_id="6.3", **args))
    assert "No inventory is linked to the current full snapshot." in report[0]
    assert "0 workloads with a role, 0 distinct roles, 0 shared roles" in report[0]
    assert all("full-only" not in page and ROLE_ARN not in page for page in report)
