"""Phase 6 preserves ECR review guidance without treating settings as coverage."""

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    call_server_tool,
    entry,
    make_project,
    save_full_snapshot,
    unalias,
)
from tests.mcp.test_workload_inventory import data_rows, pages
from tests.mcp.test_workload_roles import EMPTY, REGION

REGISTRY = "ecr/registry_scanning_configuration"


@pytest.mark.parametrize("language", ["en", "es"])
def test_phase_6_explains_the_ecr_review_boundaries(tmp_path, language):
    es = language == "es"
    project = make_project(language=language, regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, [])
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = call_server_tool(server, "phase_start", phase_id=6)

    def item(number):
        return script.split(f"6.{number} |", 1)[1].split(f"6.{number + 1} |", 1)[0]

    assert ("política ilegible" if es else "unreadable policy") in item(4)
    assert ("fase 2" if es else "phase 2") in item(4)
    images = call_server_tool(server, "phase_facts", item_id="6.6")
    for body in (item(6), images):
        assert ("ámbito de datos de titulares" if es else "cardholder data scope") in body
        assert ("ilegible no es una política ausente" if es else "unreadable is not absent") in body
    assert "ENHANCED" in item(7) and "MANUAL" in item(7)
    vulns = call_server_tool(server, "phase_facts", item_id="6.8")
    for body in (item(8), vulns):
        assert ("imagen más reciente" if es else "latest image") in body
        assert ("no sustituyen" if es else "do not replace") in body


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_7_cites_registry_type_and_rule_scope_separately_from_observed_coverage(
    tmp_path, language
):
    es = language == "es"
    missing, basic = "eu-west-3", "eu-central-1"
    project = make_project(language=language, regions=(REGION, EMPTY, missing, basic))
    directory = create_project(project, base=tmp_path)
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(
                REGISTRY,
                REGION,
                {
                    "ScanType": "ENHANCED",
                    "Rules": [
                        {"ScanFrequency": "MANUAL", "RepositoryFilters": []},
                        {
                            "ScanFrequency": "CONTINUOUS_SCAN",
                            "RepositoryFilters": [
                                {"filter": "release-*", "filterType": "WILDCARD"}
                            ],
                        },
                        {"ScanFrequency": "SCAN_ON_PUSH", "RepositoryFilters": []},
                    ],
                },
            ),
            entry(REGISTRY, EMPTY, None, status=CollectionStatus.access_denied),
            entry(REGISTRY, basic, {"ScanType": "BASIC", "Rules": []}),
        ],
    )
    server = build_server(project.slug, base=tmp_path)

    def read(**kwargs):
        return unalias(call_server_tool(server, "phase_facts", item_id="6.7", **kwargs))

    report = pages(read)
    assert ("no prueba la cobertura" if es else "does not prove coverage") in report[0]
    label = "Configuración del registro privado de ECR" if es else "Private ECR registry settings"
    detail = "\n".join(report[1:])
    rows = data_rows(detail, label)
    assert len(rows) == 7  # four region rows and three rules
    enhanced = [row for row in rows if f" | {REGION} | " in row]
    assert all(f"[[evidence:{full}/{REGISTRY}@{REGION}]]" in row for row in enhanced)
    assert any("ENHANCED" in row for row in enhanced)
    assert any("CONTINUOUS_SCAN" in row and "release-*" in row for row in enhanced)
    assert any("MANUAL" in row for row in enhanced)
    assert any("SCAN_ON_PUSH" in row for row in enhanced)
    unavailable = "sin verificar" if es else "unverified"
    assert any(EMPTY in row and unavailable in row and f"@{EMPTY}]]" in row for row in rows)
    assert any(missing in row and unavailable in row and "[[evidence:" not in row for row in rows)
    assert any(basic in row and "BASIC" in row for row in rows)
    assert not data_rows(detail, "Grupo de escaneo" if es else "Scan group")
    selected = pages(read, region=REGION, resource_type="AWS_ECR_CONTAINER_IMAGE")
    assert data_rows("\n".join(selected[1:]), label) == enhanced
    non_ecr = pages(read, resource_type="AWS_LAMBDA_FUNCTION")
    assert not data_rows("\n".join(non_ecr), label)


def test_6_7_pages_every_filter_of_a_large_registry_rule(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    patterns = [f"release-{i:02d}-{'a' * 40}*" for i in range(100)]
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(
                REGISTRY,
                REGION,
                {
                    "ScanType": "ENHANCED",
                    "Rules": [
                        {
                            "ScanFrequency": "CONTINUOUS_SCAN",
                            "RepositoryFilters": [
                                {"filter": pattern, "filterType": "WILDCARD"}
                                for pattern in patterns
                            ],
                        },
                    ],
                },
            ),
        ],
    )
    server = build_server(project.slug, base=tmp_path)

    def read(**kwargs):
        return unalias(call_server_tool(server, "phase_facts", item_id="6.7", **kwargs))

    detail = "\n".join(pages(read, region=REGION)[1:])
    cited_rules = [
        row
        for row in data_rows(detail, "Private ECR registry settings")
        if "CONTINUOUS_SCAN" in row and f"[[evidence:{full}/{REGISTRY}@{REGION}]]" in row
    ]
    assert all(any(pattern in row for row in cited_rules) for pattern in patterns)
