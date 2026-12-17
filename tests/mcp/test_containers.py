"""Phase 6.9 container and EKS evidence from a saved project."""

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_ecs_workload_roles import KEY as TASKS
from tests.mcp.test_ecs_workload_roles import arn, cluster, definition, definitions, ecs, task
from tests.mcp.test_reading import (
    call_server_tool,
    clean_read,
    entry,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_workload_inventory import data_rows, pages
from tests.mcp.test_workload_roles import EMPTY, REGION

EKS = "eks/clusters"
DEFINITIONS = "ecs/task_definitions"
IMAGE = "registry.example/app:1"


def start(tmp_path, language, rows, regions=(REGION,)):
    project = make_project(language=language, regions=regions)
    directory = create_project(project, base=tmp_path)
    snapshot = save_full_snapshot(directory, project, rows)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = call_server_tool(server, "phase_start", phase_id=6)
    return directory, snapshot, server, script


def read(server, item="6.9", **filters):
    return pages(
        lambda **args: clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id=item, **args)
        ),
        **filters,
    )


def proposals(directory):
    return [
        f.proposal
        for f in read_logbook(directory).findings().values()
        if f.proposal.item_id == "6.9"
    ]


def ecs_rows(settings):
    records, tasks = [], []
    for i, overrides in enumerate(settings, 1):
        ref = arn(REGION, f"task-definition/app:{i}")
        records.append(definition(ref, containerDefinitions=[{"image": IMAGE}], **overrides))
        tasks.append(dict(task(REGION, "current", i, "RUNNING"), taskDefinitionArn=ref))
    return [ecs(REGION, cluster(REGION, "current", tasks)), definitions(REGION, *records)]


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_9_pages_all_container_flags_and_eks_logs_with_citations(tmp_path, language):
    es = language == "es"
    settings = [
        {"securityFieldsComplete": True},
        {"securityFieldsComplete": True, "networkMode": "host"},
        {"securityFieldsComplete": True, "pidMode": "host"},
        {"securityFieldsComplete": True, "ipcMode": "host"},
        *[{"securityFieldsComplete": True}] * 30,
    ]
    rows = ecs_rows(settings)
    records = rows[1].model_dump(mode="json")["data"]["definitions"]
    records[0]["definition"]["containerDefinitions"].append(
        {"image": "registry.example/sidecar:2", "privileged": True}
    )
    rows[1] = definitions(REGION, *records)
    directory, snapshot, server, script = start(
        tmp_path,
        language,
        [
            *rows,
            entry(
                EKS,
                REGION,
                [{"name": "logs-on", "version": "1.31", "enabledLogTypes": ["api", "audit"]}],
            ),
            ecs(EMPTY),
            definitions(EMPTY),
            entry(EKS, EMPTY, [{"name": "logs-off", "version": "1.30", "enabledLogTypes": []}]),
        ],
        regions=(REGION, EMPTY),
    )
    report = read(server)
    first, detail = report[0], "\n".join(report[1:])
    assert len(report) >= 4
    limit = "pods y reglas de acceso" if es else "pods and access rules"
    assert limit in first and limit in script
    assert ("Filtros: region, resources" if es else "Filters: region, resources") in first
    label = "Definición ECS" if es else "ECS definition"
    eks_label = "Clúster EKS" if es else "EKS cluster"
    assert data_rows(first, label) and data_rows(first, eks_label)
    task_rows = data_rows(detail, label)
    assert len(task_rows) == len(settings)
    for i, indicator in enumerate(
        (
            "contenedores privilegiados",
            "red del host",
            "procesos del host",
            "IPC del host",
            "sin indicadores",
        )
        if es
        else ("privileged container", "host networking", "host process", "host IPC", "no flags"),
        1,
    ):
        assert any(f"task-definition/app:{i} |" in row and indicator in row for row in task_rows)
    assert all(f"[[evidence:{snapshot}/{DEFINITIONS}@{REGION}]]" in row for row in task_rows)
    clusters = data_rows(detail, eks_label)
    assert len(clusters) == 2
    for name, region, text in (
        ("logs-on", REGION, "api, audit"),
        ("logs-off", EMPTY, "desactivado" if es else "off"),
    ):
        assert any(
            name in row and text in row and f"[[evidence:{snapshot}/{EKS}@{region}]]" in row
            for row in clusters
        )
    assert "1.31" in detail and "1.30" in detail
    assert ("sin clústeres ECS" if es else "no ECS clusters") in detail

    only = "\n".join(
        read(server, region=REGION, resources=["logs-on", arn(REGION, "task-definition/app:1")])[1:]
    )
    assert len(data_rows(only, label)) == len(data_rows(only, eks_label)) == 1
    assert not data_rows("\n".join(read(server, resources=["logs"])), eks_label)
    assert not data_rows("\n".join(read(server, region="eu-west")), label)
    call_server_tool(server, "phase_start", phase_id=6)
    (finding,) = proposals(directory)
    assert finding.severity == "high" and finding.origin == "engine_proposed"
    assert finding.title == (
        "Contenedor privilegiado o red del host"
        if es
        else "Privileged container or host networking"
    )
    assert all(f"task-definition/app:{i}" in finding.description for i in range(1, 5))
    assert [(c.snapshot, c.key, c.region) for c in finding.citations] == [
        (snapshot, DEFINITIONS, REGION)
    ]

    runtime = "\n".join(read(server, "6.2", runtime="registry.example/sidecar:2"))
    assert ("Imagen de contenedor ECS" if es else "ECS container image") in runtime
    assert "registry.example/sidecar:2" in runtime and "task-definition/app:1" in runtime
    assert f"[[evidence:{snapshot}/{DEFINITIONS}@{REGION}]]" in runtime
    assert "not in this inventory yet" not in runtime and "aún no incluye" not in runtime
    assert IMAGE not in runtime


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "mode", ["absent", "empty_ecs", "missing", "failed", "legacy", "partial_listing", "no_snapshot"]
)
def test_6_9_distinguishes_confirmed_absence_from_gaps(tmp_path, language, mode):
    es = language == "es"
    rows = [ecs(REGION), definitions(REGION), entry(EKS, REGION, [])]
    if mode == "empty_ecs":
        rows[0] = ecs(REGION, cluster(REGION, "idle"))
    if mode == "missing":
        rows = [ecs(REGION)]
    if mode == "failed":
        rows = [ecs(REGION), definitions(REGION), entry(EKS, REGION, None, status="access_denied")]
    if mode == "legacy":
        rows = ecs_rows([{}]) + [
            entry(EKS, REGION, [{"name": "unknown-logging", "version": "1.30"}])
        ]
        records = rows[1].model_dump(mode="json")["data"]["definitions"]
        del records[0]["definition"]["containerDefinitions"]
        rows[1] = definitions(REGION, *records)
    if mode == "partial_listing":
        rows[0] = entry(TASKS, REGION, {"cluster_listing": "partial", "clusters": []})
    if mode == "no_snapshot":
        project = make_project(language=language, regions=(REGION,))
        directory = create_project(project, base=tmp_path)
        server = build_server(project.slug, base=tmp_path)
        snapshot = None
    else:
        directory, snapshot, server, _ = start(tmp_path, language, rows)
    first, *rest = read(server)
    proposal = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
    assert (proposal in first) is (mode == "absent")
    if mode == "absent":
        assert all(f"[[evidence:{snapshot}/{key}@{REGION}]]" in first for key in (TASKS, EKS))
    if mode in {"absent", "empty_ecs"}:
        assert ("sin clústeres EKS" if es else "no EKS clusters") in "\n".join(rest)
    else:
        assert ("evidencia incompleta" if es else "evidence is incomplete") in first
        assert ("sin indicadores" if es else "no flags") not in "\n".join([first, *rest])
    if mode == "failed":
        assert f"[[evidence:{snapshot}/{EKS}@{REGION}]]" in first
    if mode == "legacy":
        assert ("desconocido" if es else "unknown") in next(
            row for row in first.splitlines() if "unknown-logging |" in row
        )
        runtime = read(server, "6.2")[0]
        assert (
            "evidencia de imágenes ECS incompleta" if es else "ECS image evidence is incomplete"
        ) in runtime
    assert not proposals(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_9_does_not_propose_finding_without_any_flag(tmp_path, language):
    directory, _, server, _ = start(
        tmp_path,
        language,
        [
            *ecs_rows(
                [{"securityFieldsComplete": True, "networkMode": "awsvpc", "pidMode": "task"}]
            ),
            entry(EKS, REGION, []),
        ],
    )
    first = read(server)[0]
    es = language == "es"
    assert ("sin indicadores" if es else "no flags") in first
    assert ("evidencia incompleta" if es else "evidence is incomplete") not in first
    assert not proposals(directory)
