import re
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_ecs_workload_roles import arn, cluster, definition, definitions, ecs, task
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    entry,
    make_project,
    save_full_snapshot,
    unalias,
)
from tests.mcp.test_workload_roles import (
    EMPTY,
    REGION,
    function,
    functions,
    instance_id,
    instances,
    read_roles,
)

EC2 = "inventory/ec2_instances"
LAMBDA = "inventory/lambda_functions"
TASKS = "ecs/tasks"
TEMPLATES = "ec2/launch_templates"


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


def pages(read, **filters):
    first = read(**filters)
    header = re.match(r"(?:Page|Página) 1 (?:of|de) (\d+)\n", first)
    assert header, first
    total = int(header[1])
    result = [first, *(read(page=page, **filters) for page in range(2, total + 1))]
    assert all(len(page) <= 4096 for page in result)
    return result


def data_rows(body, label):
    return [line for line in body.splitlines() if line.startswith(f"{label} | ")]


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_1_opens_and_pages_cited_workload_inventory(tmp_path, language):
    es = language == "es"
    summary, by_type, by_region, by_state, filters = (
        ("Resumen", "Por tipo", "Por región", "Por estado", "Filtros")
        if es
        else ("Summary", "By type", "By region", "By state", "Filters")
    )
    ec2_label, lambda_label, ecs_label = (
        ("Instancia EC2", "Función Lambda", "Tarea ECS")
        if es
        else ("EC2 instance", "Lambda function", "ECS task")
    )
    running, pending, stopped, unknown = (
        ("en ejecución", "pendiente", "detenida", "desconocido")
        if es
        else ("running", "pending", "stopped", "unknown")
    )
    stop_label, age_label, empty_label = (
        (
            "Instancia detenida",
            "Última modificación de la función",
            "Clúster sin tareas en ejecución ni pendientes",
        )
        if es
        else (
            "Stopped instance",
            "Function last modified",
            "Cluster with no running or pending tasks",
        )
    )
    template_label, definition_label = (
        ("Plantilla de lanzamiento", "Definición de tarea observada")
        if es
        else ("Launch template", "Observed task definition")
    )
    limit = (
        "no se puede determinar si están en desuso"
        if es
        else "cannot establish whether either is unused"
    )
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    linked = save_full_snapshot(
        directory,
        project,
        [
            instances(
                REGION,
                {"InstanceId": instance_id(1), "State": {"Name": "running"}},
                {
                    "InstanceId": instance_id(2),
                    "State": {"Name": "stopped"},
                    "LaunchTime": "2023-02-01T22:15:00Z",
                },
                {"InstanceId": instance_id(3)},
            ),
            functions(
                REGION,
                dict(function(REGION, "a-new"), LastModified="2024-12-31T23:59:59+0000"),
                dict(function(REGION, "z-old"), LastModified="2023-01-01T11:00:00+0000"),
                {"FunctionName": "legacy-function"},
            ),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    active = [task(REGION, "active", i, "RUNNING" if i % 2 else "PENDING") for i in range(34)]
    parked = dict(
        task(REGION, "active", 35, "STOPPED"),
        taskDefinitionArn=arn(REGION, "task-definition/stopped-only:2"),
    )
    conflict = task(REGION, "unverified", 36, "RUNNING")
    definition_arn = active[0]["taskDefinitionArn"]
    full = save_full_snapshot(
        directory,
        project,
        [
            ecs(
                REGION,
                cluster(REGION, "active", [*active, active[0], parked]),
                cluster(
                    REGION,
                    "unverified",
                    [conflict, dict(conflict, lastStatus="PENDING")],
                    detail="partial",
                ),
            ),
            ecs(EMPTY, cluster(EMPTY, "no-tasks")),
            definitions(
                REGION, definition(definition_arn), definition(parked["taskDefinitionArn"])
            ),
            entry(
                TEMPLATES,
                EMPTY,
                [{"LaunchTemplateId": "lt-0123", "LaunchTemplateName": "new-workers"}],
            ),
        ],
        inventory_snapshot=linked,
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = read_call(server, "phase_start", phase_id=6)
    assert ("Inventario de cargas de trabajo" if es else "Workload inventory") in script

    def read(**kwargs):
        return unalias(read_call(server, "phase_facts", item_id="6.1", **kwargs))

    report = pages(read)
    first = report[0]
    assert len(report) >= 3
    assert all(label in first for label in (summary, by_type, by_region, by_state, limit))
    assert f"{by_type}: {ec2_label}=3, {lambda_label}=3, {ecs_label}=34" in first
    assert f"{by_region}: {REGION}=40" in first
    assert all(
        f"{label}={count}" in first
        for label, count in ((running, 18), (pending, 17), (stopped, 1), (unknown, 4))
    )
    assert all(
        f"{label}={count}" in first
        for label, count in ((stop_label, 1), (age_label, 2), (empty_label, 1))
    )
    assert f"{filters}: region, resources" in first
    assert data_rows(first, ec2_label) and active[-1]["taskArn"] not in first
    assert limit in script
    assert ("servicio sin tareas" if es else "service with zero tasks") not in script

    detail = "\n".join(report[1:])
    assert "abandoned" not in detail.lower() and "abandonado" not in detail.lower()
    ec2_rows = data_rows(detail, ec2_label)
    assert ec2_rows == [
        f"{ec2_label} | {REGION} | {state} | {instance_id(i)} | "
        f"[[evidence:{linked}/{EC2}@{REGION}]]"
        for i, state in enumerate((running, stopped, unknown), 1)
    ]
    lambda_rows = data_rows(detail, lambda_label)
    assert lambda_rows == [
        f"{lambda_label} | {REGION} | {unknown} | {name} | [[evidence:{linked}/{LAMBDA}@{REGION}]]"
        for name in ("a-new", "legacy-function", "z-old")
    ]
    _, roles, _ = read_roles(tmp_path, project.slug, detail=True)
    observed = {
        r["task_arn"]: r["observed_state"] for r in roles if r.get("observation") == "ecs_task"
    }
    task_rows = data_rows(detail, ecs_label)
    assert len(task_rows) == len(observed) == len(active)
    assert set(task_rows) == {
        f"{ecs_label} | {REGION} | {running if state == 'RUNNING' else pending} | {ref} | "
        f"[[evidence:{full}/{TASKS}@{REGION}]]"
        for ref, state in observed.items()
    }
    assert parked["taskArn"] not in detail and conflict["taskArn"] not in detail
    assert data_rows(detail, definition_label) == [
        f"{definition_label} | {REGION} | {definition_arn} | [[evidence:{full}/{TASKS}@{REGION}]]"
    ]
    (template,) = data_rows(detail, template_label)
    assert "lt-0123" in template and f"[[evidence:{full}/{TEMPLATES}@{EMPTY}]]" in template
    (stop,) = data_rows(detail, stop_label)
    assert all(
        s in stop
        for s in (
            instance_id(2),
            stopped,
            "2023-02-01",
            "2025-01-01",
            f"[[evidence:{linked}/{EC2}@{REGION}]]",
        )
    )
    old, new = data_rows(detail, age_label)
    assert "z-old" in old and "2023-01-01" in old and "730" in old
    assert "a-new" in new and "2024-12-31" in new
    assert ("0 días" if es else "0 days") in new
    assert all(f"[[evidence:{linked}/{LAMBDA}@{REGION}]]" in row for row in (old, new))
    (empty,) = data_rows(detail, empty_label)
    assert all(
        s in empty
        for s in (
            arn(EMPTY, "cluster/no-tasks"),
            "2025-01-01",
            f"[[evidence:{full}/{TASKS}@{EMPTY}]]",
        )
    )

    filtered = "\n".join(pages(read, region=EMPTY))
    assert "lt-0123" in filtered and "no-tasks" in filtered and instance_id(1) not in filtered
    assert all(f"@{REGION}]]" not in page for page in pages(read, region=EMPTY))
    matching = "\n".join(pages(read, region=REGION, resources=[instance_id(2)]))
    assert ec2_rows[1] in matching and stop in matching
    assert ec2_rows[0] not in matching and not data_rows(matching, ecs_label)


def test_6_1_counts_legacy_only_and_does_not_infer_signals(tmp_path):
    project = make_project(regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    full = save_full_snapshot(
        directory,
        project,
        [
            instances(
                REGION,
                {"InstanceId": instance_id(1)},
                {"InstanceId": instance_id(2), "State": {"Name": "stopped"}},
            ),
            functions(REGION, {"FunctionName": "legacy-function"}),
            ecs(REGION, cluster(REGION, "not-verified-empty", detail="partial")),
            ecs(EMPTY, status=CollectionStatus.access_denied),
        ],
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    read_call(server, "phase_start", phase_id=6)
    report = pages(lambda **args: read_call(server, "phase_facts", **args))
    assert "By type: EC2 instance=2, Lambda function=1, ECS task=0" in report[0]
    assert (
        "Stopped instance=0, Function last modified=0, Cluster with no running or pending tasks=0"
        in report[0]
    )
    body = "\n".join(report[1:])
    assert (
        f"EC2 instance | {REGION} | unknown | {instance_id(1)} | [[evidence:{full}/{EC2}@{REGION}]]"
        in body
    )
    assert (
        f"Lambda function | {REGION} | unknown | legacy-function | "
        f"[[evidence:{full}/{LAMBDA}@{REGION}]]" in body
    )
    assert "Access denied" in body and f"[[evidence:{full}/{TASKS}@{EMPTY}]]" in body


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_7_declares_legacy_snapshot_without_coverage(tmp_path, language):
    project = make_project(language=language, regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    status_key = "inspector2/account_status"
    full = save_full_snapshot(
        directory,
        project,
        [entry(status_key, REGION, {"accounts": [{"state": {"status": "ENABLED"}}]})],
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    read_call(server, "phase_start", phase_id=6)
    report = pages(
        lambda **args: read_call(server, "phase_facts", item_id="6.7", **args),
    )
    assert ("Brecha de cobertura" if language == "es" else "Coverage gap") in report[0]
    assert f"[[evidence:{full}/{status_key}@{REGION}]]" in "\n".join(report)


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("mode", ["disabled", "mixed", "inactive", "partial"])
def test_6_7_renders_cited_scan_coverage_and_proposes_gaps(tmp_path, language, mode):
    from drystone.logbook.store import read_logbook

    es = language == "es"
    status_key, coverage_key = "inspector2/account_status", "inspector2/coverage"
    ec2_type, lambda_type, image_type = (
        "AWS_EC2_INSTANCE",
        "AWS_LAMBDA_FUNCTION",
        "AWS_ECR_CONTAINER_IMAGE",
    )
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    linked = save_full_snapshot(
        directory,
        project,
        [
            instances(REGION, {"InstanceId": instance_id(1), "State": {"Name": "running"}}),
            functions(REGION, function(REGION, "processor")),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    active = {
        "resource_type": lambda_type,
        "scan_type": "PACKAGE",
        "scan_status_code": "ACTIVE",
        "scan_status_reason": "SUCCESSFUL",
        "count": 2,
    }
    expired = {
        **active,
        "resource_type": image_type,
        "scan_status_code": "INACTIVE",
        "scan_status_reason": "SCAN_ELIGIBILITY_EXPIRED",
        "count": 3,
    }
    extra = [{**active, "scan_status_reason": f"TEST_REASON_{i:02}"} for i in range(24)]
    inactive = {
        **active,
        "resource_type": ec2_type,
        "scan_status_code": "INACTIVE",
        "scan_status_reason": "EXCLUDED_BY_TAG",
        "count": 1,
    }
    sources = []
    for region in (REGION, EMPTY):
        enabled = mode != "disabled" and region == REGION
        sources.extend(
            [
                entry(
                    status_key,
                    region,
                    {
                        "accounts": [
                            {
                                "accountId": project.account_id,
                                "state": {"status": "ENABLED" if enabled else "DISABLED"},
                                "resourceState": {
                                    "ec2": {
                                        "status": "ENABLED" if mode == "inactive" else "DISABLED"
                                    },
                                    "lambda": {"status": "ENABLED" if enabled else "DISABLED"},
                                    "lambdaCode": {"status": "ENABLED" if enabled else "DISABLED"},
                                },
                            }
                        ]
                    },
                ),
                entry(
                    coverage_key,
                    region,
                    {
                        "code_scanning_status": "ENABLED" if enabled else "DISABLED",
                        "rows": (
                            [active, expired, *extra, *([inactive] if mode == "inactive" else [])]
                            if enabled
                            else []
                        ),
                    }
                    if not (enabled and mode == "partial")
                    else None,
                    status=(
                        CollectionStatus.error
                        if enabled and mode == "partial"
                        else CollectionStatus.collected
                    ),
                ),
            ]
        )
    full = save_full_snapshot(directory, project, sources, inventory_snapshot=linked)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = read_call(server, "phase_start", phase_id=6)
    script_item = script.split("6.7 |", 1)[1].split("6.8 |", 1)[0]
    assert "phase_facts" in script_item
    assert "Later evidence" not in script_item and "Se añadirán" not in script_item
    read_call(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(read_call(server, "phase_facts", item_id="6.7", **kwargs))

    report = pages(read)
    body = "\n".join(report[1:])
    assert ("Filtros: region, resource_type" if es else "Filters: region, resource_type") in report[
        0
    ]
    assert f"[[evidence:{full}/{coverage_key}@{REGION}]]" in body
    findings = [
        state
        for state in read_logbook(directory).findings().values()
        if state.proposal.item_id == "6.7"
    ]
    if mode == "mixed":
        assert len(report) >= 3
        assert ("sin escaneo" if es else "not scanned") in body
        assert ("Ya no elegible" if es else "No longer eligible") in body
        assert "SCAN_ELIGIBILITY_EXPIRED" in body
        assert (
            "Escaneo de código Lambda: activo" if es else "Lambda code scanning: active"
        ) in body
        detail = data_rows(body, "Grupo de escaneo" if es else "Scan group")
        assert len(detail) == 26 and all(
            f"[[evidence:{full}/{coverage_key}@{REGION}]]" in row for row in detail
        )
        only_images = "\n".join(pages(read, region=REGION, resource_type=image_type)[1:])
        assert data_rows(only_images, "Grupo de escaneo" if es else "Scan group") == [
            row for row in detail if image_type in row
        ]
        assert EMPTY not in only_images and lambda_type not in only_images
        assert "SCAN_ELIGIBILITY_EXPIRED" not in "\n".join(pages(read, resource_type="AWS_ECR"))
    elif mode == "disabled":
        assert (
            "Escaneo deshabilitado en todas las regiones"
            if es
            else "Scanning disabled in every region"
        ) in report[0]
        assert "SUCCESSFUL" not in body
        assert (
            "Escaneo de código Lambda: deshabilitado" if es else "Lambda code scanning: disabled"
        ) in body
    elif mode == "inactive":
        assert "EXCLUDED_BY_TAG" in body
    else:
        assert ("Brecha de cobertura" if es else "Coverage gap") in body
        assert "SUCCESSFUL" not in body and "SCAN_ELIGIBILITY_EXPIRED" not in body
        assert not findings
        return
    (finding,) = findings
    assert finding.accepted is None and finding.proposal.severity == "medium"
    assert finding.proposal.title == (
        "Escaneo deshabilitado donde hay cargas elegibles"
        if es
        else "Scanning disabled where eligible workloads exist"
    )
    assert {citation.key for citation in finding.proposal.citations} == {
        status_key,
        coverage_key,
        EC2,
        *([LAMBDA] if mode == "disabled" else []),
    }
    assert {citation.snapshot for citation in finding.proposal.citations} == {full, linked}
