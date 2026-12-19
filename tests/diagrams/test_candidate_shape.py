"""Exercise the closed diagram shape through MCP before the fake renderer runs."""

import pytest

from drystone.project.store import save_language
from tests.mcp.test_diagram_tools import _call
from tests.mcp.test_diagram_tools import capture_renderer as capture_renderer
from tests.mcp.test_diagram_tools import network as network
from tests.mcp.test_reading import call_tool


@pytest.mark.parametrize(
    ("language", "reason"),
    [("en", "unknown top-level field"), ("es", "campo de nivel superior desconocido")],
)
def test_unknown_top_level_field_names_the_field(network, capture_renderer, language, reason):
    project, directory, candidate, _ = network
    save_language(project.slug, language, base=directory.parent)
    candidate["extraElements"] = [{"label": "Unsupported sample"}]

    assert f"'extraElements': {reason}" in _call(network)
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


@pytest.mark.parametrize("alias", ["edges", "links"])
def test_connection_alias_names_the_native_field(network, capture_renderer, alias):
    _, _, candidate, _ = network
    candidate[alias] = candidate.pop("connections")

    assert f"'{alias}' → 'connections': unknown top-level field" in _call(network)
    assert not capture_renderer


def test_live_failure_shape_names_components_not_evidence(network, capture_renderer):
    _, directory, candidate, _ = network
    candidate["nodes"] = candidate.pop("components")

    result = _call(network)
    assert "'nodes' → 'components': unknown top-level field" in result
    assert "connections[0]" not in result
    assert "not shown in the cited evidence" not in result
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


@pytest.mark.parametrize(
    ("language", "reason"),
    [("en", "no element with that id"), ("es", "no hay ningún elemento con ese identificador")],
)
def test_connection_names_missing_endpoint_before_checking_evidence(
    network, capture_renderer, language, reason
):
    project, directory, candidate, _ = network
    save_language(project.slug, language, base=directory.parent)
    candidate["connections"][0]["to"] = "missing-segment"

    result = _call(network)
    assert f"connections[0].to ('missing-segment'): {reason}" in result
    assert "citation 1" not in result
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


def test_marked_relationship_still_requires_existing_endpoints(network, capture_renderer):
    project, directory, _, _ = network
    candidate = {
        "schema_version": 1,
        "diagram_type": "class",
        "meta": {"title": "Sample types"},
        "types": [{"id": "one", "label": "Sample type", "marking": "inference"}],
        "relationships": [
            {"from": "two", "to": "one", "label": "Sample link", "marking": "inference"}
        ],
    }

    result = call_tool(
        directory.parent, project.slug, "diagram_create", diagram_type="class", candidate=candidate
    )
    assert "relationships[0].from ('two'): no element with that id" in result
    assert not capture_renderer


def test_boundary_reference_names_missing_member(network, capture_renderer):
    _, _, candidate, _ = network
    candidate["boundaries"][0]["wraps"].append("missing-member")

    assert "boundaries[0].wraps[2] ('missing-member'): no element with that id" in _call(network)
    assert not capture_renderer


@pytest.mark.parametrize(
    ("language", "hint"),
    [
        ("en", "draw VPCs and subnets as components inside the region boundary"),
        ("es", "dibuja las VPC y las subredes como componentes dentro del límite de la región"),
    ],
)
def test_boundary_kind_explains_how_to_draw_vpcs_and_subnets(
    network, capture_renderer, language, hint
):
    project, directory, candidate, _ = network
    save_language(project.slug, language, base=directory.parent)
    candidate["boundaries"][0]["kind"] = "vpc"

    result = _call(network)
    assert "boundaries[0]:" in result
    assert hint in result
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


def test_supported_top_level_fields_reach_the_renderer(network, capture_renderer):
    _, _, candidate, _ = network
    candidate["title"] = candidate["meta"].pop("title")
    candidate["layout"] = {"mode": "auto"}
    candidate["cards"] = []

    assert _call(network).startswith("Diagram created:")
    (prepared,) = capture_renderer
    assert prepared["meta"]["title"] == "Saved network"
    assert prepared["layout"] == candidate["layout"]
    assert prepared["cards"] == []


def test_lifecycle_groups_are_elements_but_layout_is_not_a_lifecycle_field(
    network, capture_renderer
):
    project, directory, _, _ = network
    candidate = {
        "schema_version": 1,
        "diagram_type": "lifecycle",
        "meta": {"title": "Sample lifecycle"},
        "mainPath": ["first", "last"],
        "states": [
            {
                "id": "first",
                "type": "start",
                "label": "First",
                "group": "sample",
                "marking": "inference",
            },
            {"id": "last", "type": "success", "label": "Last", "marking": "inference"},
        ],
        "transitions": [{"from": "first", "to": "last", "label": "Finish", "marking": "inference"}],
        "groups": [{"id": "sample", "label": "Sample group"}],
        "layout": {"mode": "auto"},
    }

    def create():
        return call_tool(
            directory.parent,
            project.slug,
            "diagram_create",
            diagram_type="lifecycle",
            candidate=candidate,
        )

    assert "'layout': unknown top-level field" in create()
    del candidate["layout"]
    assert "groups[0]: missing snapshot citation" in create()
    assert not capture_renderer

    candidate["groups"][0]["marking"] = "inference"
    assert create().startswith("Diagram created:")
    (prepared,) = capture_renderer
    assert prepared["groups"] == [{"id": "sample", "label": "[I] Sample group"}]
