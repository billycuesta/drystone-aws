import asyncio
import json
import shutil

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client
from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases import loader
from drystone.phases.progress import close_phase, start_phase
from drystone.project.store import create_project, load_project
from tests.mcp.test_confirm import CONFIRMATION_PROTOCOLS, call_text
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    ("language", "alias", "phase_id"),
    [
        ("en", 1, "phase-1"),
        ("es", "5", "phase-5"),
        ("es", "fase 1", "phase-1"),
        ("en", "phase 1", "phase-1"),
        ("en", "phase_1", "phase-1"),
        ("es", "iNvEnToRy", "phase-1"),
        ("es", " IAM  Y GESTION DE USUARIOS ", "phase-4"),
    ],
)
def test_start_accepts_phase_alias_and_saves_canonical_id(tmp_path, language, alias, phase_id):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, ())
    server = build_server(project.slug, base=tmp_path)

    output = call_server_tool(server, "phase_start", phase_id=alias)

    assert "Phase started." in output
    assert f"{phase_id}:" in output
    assert f"{phase_id.removeprefix('phase-')}.1 |" in output
    assert load_project(project.slug, base=tmp_path).active_phase == phase_id
    (started,) = read_logbook(directory).by_type("phase_started")
    assert started.entry.phase_id == phase_id


@pytest.mark.parametrize(
    ("language", "titles"),
    [
        ("en", ("Inventory", "IAM and user management", "Permissions", "Compute resources")),
        ("es", ("Inventario", "IAM y gestión de usuarios", "Permisos", "Recursos de cómputo")),
    ],
)
@pytest.mark.parametrize("alias", ["phase-99", "unknown"])
def test_unknown_or_unavailable_phase_lists_valid_localized_ids_without_writes(
    tmp_path, language, titles, alias
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)
    before = read_logbook(directory)

    async def unexpected_question(ctx, params):
        pytest.fail(f"Invalid phase prompted for confirmation: {params.message}")

    for tool in ("phase_start", "phase_status", "phase_close", "phase_reopen"):
        output = call_text(server, tool, {"phase_id": alias}, callback=unexpected_question)
        for number, title in zip((1, 4, 5, 6), titles, strict=True):
            assert f"phase-{number}: {title}" in output
        assert "phase-99:" not in output
    assert read_logbook(directory) == before
    assert load_project(project.slug, base=tmp_path).active_phase is None


def test_ambiguous_normalized_title_lists_valid_ids_without_starting(tmp_path, monkeypatch):
    catalog = tmp_path / "catalog"
    shutil.copytree(loader.catalog_directory(), catalog)
    translation_path = catalog / "translations" / "es.json"
    translation = json.loads(translation_path.read_text(encoding="utf-8"))
    translation["phase-4"]["title"] = "Invéntario"
    translation_path.write_text(json.dumps(translation), encoding="utf-8")
    monkeypatch.setattr(loader, "catalog_directory", lambda: catalog)
    loader._catalog.cache_clear()
    try:
        project = make_project(language="es")
        directory = create_project(project, base=tmp_path)
        server = build_server(project.slug, base=tmp_path)
        before = read_logbook(directory)

        output = call_server_tool(server, "phase_start", phase_id="inventario")

        assert "ambigu" in output.lower()
        assert "phase-1: Inventario" in output
        assert "phase-4: Invéntario" in output
        assert "phase-5: Permisos" in output
        assert read_logbook(directory) == before
        assert load_project(project.slug, base=tmp_path).active_phase is None
        assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-1")
    finally:
        loader._catalog.cache_clear()


@pytest.mark.parametrize(
    ("language", "rows"),
    [
        (
            "en",
            (
                "phase-1: Inventory — closed",
                "phase-2: Internet exposure — not started",
                "phase-3: Network and segmentation — not started",
                "phase-4: IAM and user management — in progress",
                "phase-5: Permissions — not started",
                "phase-6: Compute resources — not started",
                "phase-7: Data and secrets — not started",
                "phase-8: Attack paths — not started",
                "phase-9: Logging and detection — not started",
            ),
        ),
        (
            "es",
            (
                "phase-1: Inventario — cerrada",
                "phase-2: Exposición a internet — sin iniciar",
                "phase-3: Red y segmentación — sin iniciar",
                "phase-4: IAM y gestión de usuarios — en curso",
                "phase-5: Permisos — sin iniciar",
                "phase-6: Recursos de cómputo — sin iniciar",
                "phase-7: Datos y secretos — sin iniciar",
                "phase-8: Rutas de ataque — sin iniciar",
                "phase-9: Registro y detección — sin iniciar",
            ),
        ),
    ],
)
def test_project_status_without_active_phase_lists_localized_lifecycle_states(
    tmp_path, language, rows
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, ())
    start_phase(directory, "phase-1")
    close_phase(directory, "phase-1")
    start_phase(directory, "phase-4")
    server = build_server(project.slug, base=tmp_path)

    output = call_server_tool(server, "project_status")

    assert "Active phase: none" in output
    assert tuple(line for line in output.splitlines() if line.startswith("phase-")) == rows


def test_alias_does_not_bypass_full_snapshot_start_gate(tmp_path):
    project = make_project(language="es")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    before = read_logbook(directory)

    output = call_server_tool(server, "phase_start", phase_id="PERMISOS")

    assert "phase 5 requires a readable full snapshot" in output
    assert read_logbook(directory) == before
    assert load_project(project.slug, base=tmp_path).active_phase is None


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_close_and_reopen_aliases_keep_confirmation_and_prior_closure(tmp_path, protocol):
    project = make_project(language="es")
    directory = create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id="phase-1")
    before = read_logbook(directory)

    status = call_server_tool(server, "phase_status", phase_id="INVENTARIO")
    assert "phase-1:" in status and "Status: in_progress" in status
    assert "not closed" in call_server_tool(server, "phase_reopen", phase_id="fase 1")
    arguments = {"phase_id": 1}

    async def decline(ctx, params):
        assert "¿Cerrar Fase 1 · Inventario?" in params.message
        return ElicitResult(action="accept", content={"decision": "No cerrar"})

    assert call_text(server, "phase_close", arguments, callback=decline, protocol=protocol) == (
        "Fase mantenida abierta: el auditor decidió no cerrarla; no se cerró nada."
    )
    assert read_logbook(directory) == before

    async def accept(ctx, params):
        assert "¿Cerrar Fase 1 · Inventario?" in params.message
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    result = call_text(server, "phase_close", arguments, callback=accept, protocol=protocol)
    assert "phase-1 closed" in result
    assert "Confirmation dialog shown; the auditor chose to close." in result
    (closed,) = read_logbook(directory).by_type("phase_closed")
    assert closed.entry.declared_limitations
    assert call_server_tool(server, "phase_reopen", phase_id="fase 1") == "phase-1 reopened"
    view = read_logbook(directory)
    assert view.by_type("phase_closed") == (closed,)
    (reopened,) = view.by_type("phase_reopened")
    assert reopened.entry.phase_id == "phase-1"


def test_phase_tools_advertise_canonical_ids_and_numeric_input(tmp_path):
    project = make_project()
    create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)

    async def list_tools():
        async with Client(InMemoryTransport(server)) as client:
            return (await client.list_tools()).tools

    tools = {tool.name: tool for tool in asyncio.run(list_tools())}
    for name in ("phase_start", "phase_status", "phase_close", "phase_reopen"):
        tool = tools[name]
        assert "phase-N" in tool.description
        schema = tool.input_schema["properties"]["phase_id"]
        assert {"type": "integer"} in schema["anyOf"]
        assert {"type": "string"} in schema["anyOf"]


@pytest.mark.parametrize(
    ("language", "title", "objective", "milestone", "limit", "question", "rationale"),
    [
        (
            "en",
            "Compute resources",
            "what runs code in the account",
            "actual vulnerability scan coverage",
            "AWS shows the runtime or image, not the libraries or framework",
            "Which workloads are deployed",
            "Signals of possible abandonment",
        ),
        (
            "es",
            "Recursos de cómputo",
            "qué ejecuta código en la cuenta",
            "cobertura real de escaneo de vulnerabilidades",
            "AWS muestra el runtime o la imagen, no las bibliotecas ni el framework",
            "Qué cargas de trabajo están desplegadas",
            "Indicios de posible abandono",
        ),
    ],
)
def test_phase_six_opens_with_localized_script(
    tmp_path, language, title, objective, milestone, limit, question, rationale
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, ())
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)

    output = call_server_tool(server, "phase_start", phase_id="phase-6")

    assert "Phase started." in output
    assert f"phase-6: {title}" in output
    assert load_project(project.slug, base=tmp_path).active_phase == "phase-6"
    assert "Required progress: 0/9" in output
    for number in range(1, 12):
        item_id = f"6.{number}"
        kind = "required" if number <= 9 else "optional"
        assert f"{item_id} | {loader.get_item_title(item_id, language)} | {kind} |" in output
    for text in (objective, milestone, limit, question, rationale):
        assert text in output
    assert output.index(limit) < output.index("6.1 |")
    phase = loader.get_phase("phase-6")
    labels = (
        ("Question", "Why it matters", "Background")
        if language == "en"
        else ("Pregunta", "Por qué importa", "Contexto")
    )
    for label in labels:
        assert sum(line.startswith(f"{label}: ") for line in output.splitlines()) == 11
    for item in phase.items:
        for text in (item.question, item.why_it_matters, item.background):
            assert (text in output) == (language == "en")


@pytest.mark.parametrize("language", ["en", "es"])
def test_phase_eight_component_contract_is_localized_and_read_only(tmp_path, language):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, ())
    server = build_server(project.slug, base=tmp_path)
    start_phase(directory, "phase-1")
    before = len(read_logbook(directory).entries)
    script = call_server_tool(server, "phase_start", phase_id=8)
    assert (
        "From a compromised component" if language == "en" else "Desde un componente comprometido"
    ) in script
    summary = call_server_tool(server, "phase_facts", item_id="8.5")
    assert ("Candidates" if language == "en" else "Candidatas") in summary
    assert ("evidence" if language == "en" else "evidencia") in summary.lower()
    assert len(read_logbook(directory).entries) == before + 1  # phase_start only
