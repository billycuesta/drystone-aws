"""Phase 6.10 shows saved deployment settings without proposing findings."""

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.project.store import create_project
from tests.mcp.test_containers import read, start
from tests.mcp.test_reading import (
    call_server_tool as _raw_call_server_tool,
)
from tests.mcp.test_reading import (
    entry,
    make_project,
    unalias,
    without_long_read_notice,
)
from tests.mcp.test_workload_inventory import data_rows
from tests.mcp.test_workload_roles import EMPTY, REGION

PIPELINES = "codepipeline/pipelines"
PROJECTS = "codebuild/projects"
APIS = {
    PIPELINES: ("codepipeline:ListPipelines", "codepipeline:GetPipeline"),
    PROJECTS: ("codebuild:ListProjects", "codebuild:BatchGetProjects"),
}


def call_server_tool(server, name, **arguments):
    """Reply as the auditor reads it: own-account alias resolved and long-read notice dropped."""
    return without_long_read_notice(unalias(_raw_call_server_tool(server, name, **arguments)))


def saved(key, region, rows, status="collected"):
    return entry(key, region, rows, status=status).model_copy(update={"api_calls": APIS[key]})


def read_chain(server, **filters):
    return read(server, "6.10", **filters)


def assert_no_finding(directory):
    assert not any(
        f.proposal.item_id == "6.10" for f in read_logbook(directory).findings().values()
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_10_summary_detail_filters_and_citations(tmp_path, language):
    es = language == "es"
    pipelines = [
        {
            "name": f"pipeline-{i:02d}",
            "manualApproval": i != 0,
            "sources": [{"provider": "CodeStarSourceConnection" if i < 2 else "S3"}],
        }
        for i in range(42)
    ]
    projects = [
        {
            "name": "builder-one",
            "privilegedMode": True,
            "sources": [{"type": "GITHUB"}, {"type": "S3"}],
        },
        {"name": "builder-two", "privilegedMode": False, "sources": [{"type": "NO_SOURCE"}]},
    ]
    directory, snapshot, server, script = start(
        tmp_path,
        language,
        [
            saved(PIPELINES, REGION, pipelines),
            saved(PROJECTS, REGION, projects),
            saved(PIPELINES, EMPTY, [pipelines[0]]),
            saved(PROJECTS, EMPTY, []),
        ],
        regions=(REGION, EMPTY),
    )
    first, *pages = read_chain(server)
    limit = "historial de ejecuciones" if es else "execution history"
    assert limit in first.lower() and limit in script.lower()
    assert not next(item for item in get_phase("phase-6").items if item.id == "6.10").required
    assert ("Filtros: region, resources" if es else "Filters: region, resources") in first
    assert ("2 sin aprobación manual" if es else "2 without manual approval") in first
    assert ("1 con modo privilegiado" if es else "1 with privileged mode") in first
    assert len(pages) >= 3
    detail = "\n".join(pages)
    pipeline_label = "Pipeline de CodePipeline" if es else "CodePipeline pipeline"
    build_label = "Proyecto de CodeBuild" if es else "CodeBuild project"
    source_label = "Origen" if es else "Source"
    p_rows = data_rows(detail, pipeline_label)
    b_rows = data_rows(detail, build_label)
    s_rows = data_rows(detail, source_label)
    assert len(p_rows) == 43 and len(b_rows) == 2 and len(s_rows) == 46
    for region in (REGION, EMPTY):
        for pipeline in pipelines if region == REGION else pipelines[:1]:
            name = pipeline["name"]
            marker = f"[[evidence:{snapshot}/{PIPELINES}@{region}]]"
            row = next(row for row in p_rows if f"{region} | {name} |" in row)
            status = (
                ("con aprobación manual" if es else "manual approval configured")
                if pipeline["manualApproval"]
                else ("sin aprobación manual" if es else "no manual approval")
            )
            assert status in row and marker in row
            assert any(
                f"{region} | {name} |" in row
                and pipeline["sources"][0]["provider"] in row
                and marker in row
                for row in s_rows
            )
    marker = f"[[evidence:{snapshot}/{PROJECTS}@{REGION}]]"
    assert ("modo privilegiado activado" if es else "privileged mode enabled") in b_rows[0]
    assert ("modo privilegiado desactivado" if es else "privileged mode disabled") in b_rows[1]
    assert all(marker in row for row in b_rows)
    for name, kind in [
        ("builder-one", "GITHUB"),
        ("builder-one", "S3"),
        ("builder-two", "NO_SOURCE"),
    ]:
        assert any(
            f"{REGION} | {name} |" in row and kind in row and marker in row for row in s_rows
        )

    filtered = "\n".join(
        read_chain(server, region=REGION, resources=["pipeline-00", "builder-one"])[1:]
    )
    assert len(data_rows(filtered, pipeline_label)) == len(data_rows(filtered, build_label)) == 1
    assert len(data_rows(filtered, source_label)) == 3
    for filters in ({"resources": ["pipeline"]}, {"region": REGION[:-1]}):
        report = "\n".join(read_chain(server, **filters))
        assert not data_rows(report, pipeline_label)
        assert ("No hay filas que coincidan" if es else "No matching rows") in report
    assert ("Filtros:" if es else "Filters:") in call_server_tool(
        server, "phase_facts", detail=True, item_id="6.10", vpc="vpc-abc"
    )
    call_server_tool(server, "phase_start", phase_id=6)
    assert_no_finding(directory)


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("mode", ["empty", "missing", "failed", "legacy", "partial", "no_snapshot"])
def test_6_10_distinguishes_empty_from_unknown(tmp_path, language, mode):
    es = language == "es"
    rows = [saved(PIPELINES, REGION, []), saved(PROJECTS, REGION, [])]
    if mode == "missing":
        rows.pop()
    if mode == "failed":
        rows[1] = saved(PROJECTS, REGION, None, status="access_denied")
    if mode == "legacy":
        rows[1] = entry(PROJECTS, REGION, [])
    if mode == "partial":
        rows = [
            saved(PIPELINES, REGION, [{"name": "unknown-approval", "sources": [{}]}]),
            saved(
                PROJECTS,
                REGION,
                [{"name": "unknown-privilege", "sources": [{"type": ["PRIVATE"]}]}],
            ),
        ]
    if mode == "no_snapshot":
        project = make_project(language=language, regions=(REGION,))
        directory = create_project(project, base=tmp_path)
        server = build_server(project.slug, base=tmp_path)
        snapshot = None
    else:
        directory, snapshot, server, _ = start(tmp_path, language, rows)
    first, *rest = read_chain(server)
    empty = (
        "No se recopilaron pipelines ni proyectos"
        if es
        else "No pipelines or build projects were collected"
    )
    gap = "evidencia incompleta" if es else "evidence is incomplete"
    assert (empty in first) is (mode == "empty")
    assert (gap in first) is (mode != "empty")
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") not in first
    if mode == "empty":
        for key in APIS:
            assert f"[[evidence:{snapshot}/{key}@{REGION}]]" in "\n".join(rest)
    if mode in {"failed", "legacy", "partial"}:
        assert f"[[evidence:{snapshot}/{PROJECTS}@{REGION}]]" in first
    if mode == "partial":
        detail = "\n".join(rest)
        assert "PRIVATE" not in detail
        assert ("desconocido" if es else "unknown") in next(
            row for row in detail.splitlines() if "unknown-approval |" in row
        )
        assert ("desconocido" if es else "unknown") in next(
            row for row in detail.splitlines() if "unknown-privilege |" in row
        )
        assert gap in read_chain(server, resources=["not-a-match"])[0]
    assert_no_finding(directory)
