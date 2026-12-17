from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    clean_read,
    entry,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_workload_inventory import TEMPLATES, data_rows, pages
from tests.mcp.test_workload_roles import EC2, EMPTY, REGION, instance_id, instances


def options(tokens, endpoint="enabled", hop=2):
    return {"HttpTokens": tokens, "HttpEndpoint": endpoint, "HttpPutResponseHopLimit": hop}


def version(number, **metadata):
    return {"VersionNumber": number, "LaunchTemplateData": {"MetadataOptions": metadata}}


def template(name, versions, **selectors):
    return {
        "LaunchTemplateId": f"lt-{name}",
        "LaunchTemplateName": name,
        "Versions": versions,
        **selectors,
    }


def saved_project(base, language, regions, inventory, templates):
    project = make_project(language=language, regions=regions)
    directory = create_project(project, base=base)
    linked = save_full_snapshot(
        directory, project, inventory, kind="inventory", started_at=NOW - timedelta(days=1)
    )
    full = save_full_snapshot(directory, project, templates, inventory_snapshot=linked)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=base)

    def read(**kwargs):
        return clean_read(call_server_tool(server, "phase_facts", item_id="6.5", **kwargs))

    return directory, linked, full, server, read


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("default,latest", [(2, 4), (3, 5)])
def test_6_5_reports_effective_state_and_only_flags_current_template_versions(
    tmp_path, language, default, latest
):
    es = language == "es"
    instance_label = "Instancia efectiva" if es else "Effective instance"
    future_label = "Instancia futura" if es else "Future instance"
    active = [
        {"InstanceId": instance_id(n), "MetadataOptions": metadata}
        for n, metadata in enumerate(
            [options("required", hop=1), options("optional"), options("optional", "disabled")], 1
        )
    ]
    versions = [
        version(1, **options("optional")),
        version(default, **options("optional" if default == 2 else "required")),
        version(latest, **options("optional" if latest == 5 else "required")),
    ]
    extra = [version(i, **options("required")) for i in range(1, 35)]
    directory, linked, full, server, read = saved_project(
        tmp_path,
        language,
        (REGION, EMPTY),
        [instances(REGION, *active), instances(EMPTY)],
        [
            entry(
                TEMPLATES,
                REGION,
                [
                    template(
                        "app", versions, DefaultVersionNumber=default, LatestVersionNumber=latest
                    )
                ],
            ),
            entry(
                TEMPLATES,
                EMPTY,
                [template("second", extra, DefaultVersionNumber=34, LatestVersionNumber=34)],
            ),
        ],
    )
    script = call_server_tool(server, "phase_start", phase_id=6)
    section = script.split("6.5 |", 1)[1].split("6.6 |", 1)[0]
    assert ("lanzamientos futuros" if es else "future launches") in section
    assert ("límite de saltos" if es else "hop limit") in section
    assert "Later instance inventory" not in section and "Se añadirán" not in section

    first, *detail = pages(read)
    assert len(detail) >= 2
    assert ("3 instancias, 37 versiones" if es else "3 instances, 37 versions") in first
    assert ("Filtros: region, resources" if es else "Filters: region, resources") in first
    assert data_rows(first, instance_label) and data_rows(first, future_label)
    body = "\n".join(detail)
    required, optional, disabled = instance_rows = data_rows(body, instance_label)
    assert all(f"[[evidence:{linked}/{EC2}@{REGION}]]" in row for row in instance_rows)
    token_label = "Tokens de metadatos" if es else "Token requirement"
    assert f"{token_label}: {'obligatorios' if es else 'required'}" in required
    assert ("Límite de saltos: 1" if es else "Hop limit: 1") in required
    optional_text = f"{token_label}: {'opcionales' if es else 'optional'}"
    assert optional_text in optional
    assert ("Endpoint: deshabilitado" if es else "Endpoint: disabled") in disabled
    future = data_rows(body, future_label)
    assert len(future) == 37
    assert all(f"[[evidence:{full}/{TEMPLATES}@" in row for row in future)
    old, default_row, latest_row = [row for row in future if " | lt-app | " in row]
    assert ("Versión 1 (otra)" if es else "Version 1 (other)") in old
    assert optional_text in old
    assert (
        f"Versión {default} (predeterminada)" if es else f"Version {default} (default)"
    ) in default_row
    assert (
        f"Versión {latest} (más reciente)" if es else f"Version {latest} (latest)"
    ) in latest_row
    assert (
        "Versión 34 (predeterminada, más reciente)" if es else "Version 34 (default, latest)"
    ) in body

    def rows(label, **filters):
        return data_rows("\n".join(pages(read, **filters)[1:]), label)

    assert rows(instance_label, region=REGION, resources=[instance_id(2)]) == [optional]
    assert rows(future_label, region=EMPTY, resources=["lt-app"]) == []
    assert rows(future_label, resources=["app"]) == [old, default_row, latest_row]
    assert rows(future_label, resources=["lt-app"]) == [old, default_row, latest_row]
    assert rows(future_label, resources=["lt-ap"]) == []
    assert rows(future_label, region=REGION[:-1]) == []
    assert ("no vpc" if es else "not vpc") in read(vpc="vpc-1")

    [state] = read_logbook(directory).findings().values()
    proposal = state.proposal
    assert state.undecided and proposal.item_id == "6.5" and proposal.severity == "medium"
    assert proposal.title == (
        "Se permite la versión anterior de metadatos" if es else "Older metadata version allowed"
    )
    risky_version = 2 if default == 2 else 5
    assert (
        f"lt-app v{risky_version}" in proposal.description
        and "lt-app v1" not in proposal.description
    )
    assert instance_id(2) in proposal.description
    assert instance_id(1) not in proposal.description and instance_id(3) not in proposal.description
    assert {(c.snapshot, c.key, c.region) for c in proposal.citations} == {
        (linked, EC2, REGION),
        (full, TEMPLATES, REGION),
    }
    call_server_tool(server, "phase_start", phase_id=6)
    assert list(read_logbook(directory).findings().values()) == [state]


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_5_proposes_cited_not_applicable_only_for_verified_empty_instances(tmp_path, language):
    es = language == "es"
    _, linked, _, _, read = saved_project(
        tmp_path,
        language,
        (REGION, EMPTY),
        [instances(REGION), instances(EMPTY)],
        [entry(TEMPLATES, REGION, []), entry(TEMPLATES, EMPTY, [])],
    )
    first = read()
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") in first
    assert all(f"[[evidence:{linked}/{EC2}@{region}]]" in first for region in (REGION, EMPTY))


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["missing", "failed", "legacy"])
def test_6_5_reports_evidence_limits_on_page_one_and_does_not_infer_safety(
    tmp_path, language, case
):
    es = language == "es"
    inventory, templates = [], []
    if case == "failed":
        inventory.append(entry(EC2, REGION, None, status="access_denied"))
        templates.append(entry(TEMPLATES, REGION, None, status="error"))
    elif case == "legacy":
        inventory.append(instances(REGION, {"InstanceId": instance_id(1)}))
        templates.append(
            entry(TEMPLATES, REGION, [template("legacy", [version(1, **options("optional"))])])
        )
    directory, linked, full, server, read = saved_project(
        tmp_path, language, (REGION,), inventory, templates
    )
    call_server_tool(server, "phase_start", phase_id=6)
    first = read()
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") not in first
    assert not read_logbook(directory).findings()
    if case == "legacy":
        assert (
            "Opciones de metadatos incompletas" if es else "Metadata options incomplete"
        ) in first
        assert (
            "Versiones predeterminada o más reciente sin verificar"
            if es
            else "Default or latest version not verified"
        ) in first
        assert ("no disponible" if es else "unknown") in first
    else:
        assert (
            "Inventario de instancias no disponible" if es else "Instance inventory unavailable"
        ) in first
        assert (
            "Evidencia de plantillas no disponible"
            if es
            else "Launch template evidence unavailable"
        ) in first
    if case != "missing":
        assert f"[[evidence:{linked}/{EC2}@{REGION}]]" in first
        assert f"[[evidence:{full}/{TEMPLATES}@{REGION}]]" in first


def test_6_5_does_not_flag_other_versions_or_disabled_future_endpoints(tmp_path):
    versions = [
        version(1, **options("optional")),
        version(2, **options("optional", "disabled")),
        version(3, **options("required")),
    ]
    directory, _, _, server, read = saved_project(
        tmp_path,
        "en",
        (REGION, EMPTY),
        [instances(REGION)],
        [
            entry(
                TEMPLATES,
                REGION,
                [template("app", versions, DefaultVersionNumber=2, LatestVersionNumber=3)],
            ),
            entry(TEMPLATES, EMPTY, []),
        ],
    )
    call_server_tool(server, "phase_start", phase_id=6)
    first, *detail = pages(read)
    assert "Proposed not applicable" not in first  # The other region has no inventory evidence.
    assert "Instance inventory unavailable" in first
    assert len(data_rows("\n".join(detail), "Future instance")) == 3
    assert not read_logbook(directory).findings()
