"""Exercise the diagram guidance and localized responses over MCP."""

import asyncio

from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.diagrams.archify import ArchifyRefused, ArchifyUnavailable
from drystone.mcp import diagram_tools
from drystone.mcp.server import build_server
from drystone.project.store import create_project, save_language, save_project
from tests.mcp.test_diagram_tools import capture_renderer as capture_renderer
from tests.mcp.test_diagram_tools import network as network
from tests.mcp.test_reading import call_server_tool, make_project


def test_diagram_guidance_uses_context_only_as_default(tmp_path):
    project = make_project(language="en")
    create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)

    async def descriptions():
        async with Client(InMemoryTransport(server)) as client:
            tools = (await client.list_tools()).tools
            return {tool.name: " ".join(tool.description.split()) for tool in tools}

    tools = asyncio.run(descriptions())
    assert "active phase and item, the default subject" in tools["diagram_context"]
    guidance = tools["diagram_create"]
    assert "call diagram_context" in guidance
    assert "active phase and item as the default subject" in guidance
    assert "current item in the conversation" in guidance
    assert "auditor may ask for any other subject" in guidance


def test_diagram_context_reads_current_project_state(tmp_path):
    project = make_project(active_phase="phase-3", active_item="3.1", language="en")
    create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)

    assert call_server_tool(server, "diagram_context") == "Active phase: phase-3\nActive item: 3.1"

    updated = project.model_copy(update={"language": "es", "active_item": "3.2"})
    save_project(project.slug, updated, base=tmp_path)
    assert call_server_tool(server, "diagram_context") == "Fase activa: phase-3\nÍtem activo: 3.2"

    no_scope = updated.model_copy(update={"active_phase": None, "active_item": None})
    save_project(project.slug, no_scope, base=tmp_path)
    assert call_server_tool(server, "diagram_context") == (
        "Fase activa: sin definir\nÍtem activo: sin definir"
    )


def test_spanish_diagram_refusals_and_install_notice(network, monkeypatch):
    project, directory, candidate, _ = network
    save_language(project.slug, "es", base=directory.parent)
    server = build_server(project.slug, base=directory.parent)

    def create():
        return call_server_tool(
            server, "diagram_create", diagram_type="architecture", candidate=candidate
        )

    node = candidate["components"][0]
    citations = node.pop("citations")
    assert create() == (
        "Diagrama rechazado. Corrige estos elementos; no se guardó ningún diagrama:\n"
        "- components[0]: falta una cita de instantánea"
    )
    node["citations"] = citations

    def unavailable(*args):
        raise ArchifyUnavailable

    monkeypatch.setattr(diagram_tools, "render_archify", unavailable)
    response = create()
    assert response.startswith("Diagrama no disponible. Instala Archify, Node.js y Chrome")
    assert "DRYSTONE_ARCHIFY" in response

    def refused(*args):
        raise ArchifyRefused("layout/overlap")

    monkeypatch.setattr(diagram_tools, "render_archify", refused)
    assert create().splitlines()[0] == (
        "Archify rechazó el diagrama. Corrige el candidato y vuelve a intentarlo."
    )
    assert not (directory / "diagrams").exists()
    assert call_server_tool(server, "diagram_list") == "No hay diagramas guardados."


def test_spanish_legend_for_a_different_subject(network, capture_renderer):
    project, directory, candidate, _ = network
    project = project.model_copy(update={"language": "es", "active_item": "3.1"})
    save_project(project.slug, project, base=directory.parent)
    server = build_server(project.slug, base=directory.parent)
    candidate["meta"]["title"] = "Otra red"
    markings = ("inference", "auditor_statement")
    for node, marking in zip(candidate["components"], markings, strict=True):
        del node["citations"]
        node["marking"] = marking

    result = call_server_tool(
        server, "diagram_create", diagram_type="architecture", candidate=candidate
    )
    assert result.startswith("Diagrama creado: diagrams/")
    (prepared,) = capture_renderer
    assert prepared["meta"]["title"] == "Otra red"
    assert prepared["meta"]["locale"] == "es"
    assert prepared["cards"][0]["title"] == "Estado de la evidencia"
    assert prepared["cards"][0]["items"] == [
        "[I] Inferencia (no verificada)",
        "[A] Declaración del auditor (no verificada)",
    ]
    listing = call_server_tool(server, "diagram_list")
    assert "Diagramas guardados (1):" in listing
    assert " | vigente" in listing
