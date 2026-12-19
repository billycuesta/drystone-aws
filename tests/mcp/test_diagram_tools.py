"""Exercise diagram refusals and deliveries over the in-memory MCP transport."""

import json
from datetime import timedelta
from pathlib import Path

import pytest

from drystone.diagrams import archify
from drystone.diagrams.archify import ArchifyRefused
from drystone.mcp import diagram_tools
from drystone.privacy.account_aliases import OWN_ALIAS
from drystone.project.store import create_project, save_language
from tests.mcp.test_reading import NOW, call_tool, entry, make_project, save_full_snapshot

VPC = "vpc-0123abcd"
SUBNET = "subnet-0123abcd"
NAME = "SyntheticAuditResource"
FOREIGN = "210987654321"
KEY = "ec2/subnets"


@pytest.fixture
def network(tmp_path):
    project = make_project(active_phase="phase-3", language="en")
    directory = create_project(project, base=tmp_path)
    region = project.regions[0]
    data = {"Subnets": [{"VpcId": VPC, "SubnetId": SUBNET, "Name": NAME}], "Account": FOREIGN}
    evidence = entry(KEY, region, data)
    snapshot = save_full_snapshot(directory, project, (evidence,))
    ref = f"[[evidence:{snapshot.replace(project.account_id, OWN_ALIAS)}/{KEY}@{region}]]"
    candidate = {
        "schema_version": 1,
        "diagram_type": "architecture",
        "meta": {"title": "Saved network", "quality_profile": "standard"},
        "components": [
            {"id": "network", "type": "cloud", "label": VPC, "pos": [80, 110]},
            {"id": "segment", "type": "cloud", "label": SUBNET, "pos": [490, 110]},
        ],
        "connections": [{"from": "network", "to": "segment"}],
        "boundaries": [{"kind": "region", "label": region, "wraps": ["network", "segment"]}],
    }
    for key in ("components", "connections", "boundaries"):
        for element in candidate[key]:
            element["citations"] = [ref]
    return project, directory, candidate, evidence


@pytest.fixture
def capture_renderer(monkeypatch):
    received = []

    def render(diagram_type, candidate, staging):
        assert diagram_type == candidate["diagram_type"]
        assert not list(staging.iterdir())
        received.append(candidate)
        return f"<!doctype html><title>Synthetic</title><pre>{json.dumps(candidate)}</pre>".encode()

    monkeypatch.setattr(diagram_tools, "render_archify", render)
    return received


def _call(network):
    project, directory, candidate, _ = network
    return call_tool(
        directory.parent,
        project.slug,
        "diagram_create",
        diagram_type="architecture",
        candidate=candidate,
    )


def test_diagram_delivers_masked_html_and_path(network, capture_renderer, monkeypatch):
    project, directory, candidate, _ = network
    candidate["meta"]["title"] = f"{NAME} {project.account_id} and {FOREIGN}"
    candidate["components"][0]["id"] = NAME
    candidate["connections"][0]["from"] = NAME
    candidate["boundaries"][0]["wraps"][0] = NAME
    candidate["components"][0]["sublabel"] = NAME

    def forbidden(*args, **kwargs):
        pytest.fail("diagram creation must not construct an AWS session")

    monkeypatch.setattr("botocore.session.Session.create_client", forbidden)
    result = _call(network)
    (html,) = (directory / "diagrams").iterdir()
    assert f"Diagram created: diagrams/{html.name}" == result
    (prepared,) = capture_renderer
    delivered = html.read_text()
    for text in (json.dumps(prepared), delivered, result):
        for secret in (project.account_id, FOREIGN, NAME):
            assert secret not in text
    assert "<ACCOUNT_1>" in delivered
    assert "external account A" in delivered
    assert "[name withheld]" in delivered
    assert "citations" not in delivered
    assert prepared["connections"][0]["from"] == prepared["components"][0]["id"]
    assert prepared["boundaries"][0]["wraps"][0] == prepared["components"][0]["id"]


def test_all_element_problems_are_returned_without_creating_files(network, capture_renderer):
    _, directory, candidate, _ = network
    del candidate["components"][0]["citations"]
    candidate["components"][1]["citations"].append("[[evidence:unknown/ec2/subnets@eu-west-1]]")
    candidate["connections"][0]["label"] = "Imaginary relationship"
    candidate["boundaries"][0]["label"] = "Imaginary region"
    before = set(directory.iterdir())
    result = _call(network)
    assert "components[0]: missing snapshot citation" in result
    assert "components[1]: citation 2: evidence is missing" in result
    assert "connections[0]: citation 1: element is not shown" in result
    assert "boundaries[0]: citation 1: a region boundary must name the cited AWS region" in result
    assert capture_renderer == []
    # The MCP server itself initializes its workspace; the diagram tool writes nothing.
    assert set(directory.iterdir()) - {directory / "mcp"} == before


@pytest.mark.parametrize("endpoints", [("segment", "network"), ("network", "segment")])
def test_link_accepts_an_explicit_ec2_reference_in_either_direction(
    network, capture_renderer, endpoints
):
    _, directory, candidate, _ = network
    source, target = endpoints
    candidate["connections"][0].update({"from": source, "to": target})
    result = _call(network)
    assert result.startswith("Diagram created:"), result
    (html,) = (directory / "diagrams").glob("*.html")
    assert result == f"Diagram created: diagrams/{html.name}"
    (prepared,) = capture_renderer
    assert prepared["connections"] == [{"from": source, "to": target}]


def test_old_citation_is_refused_even_when_same_data_remains(network, capture_renderer):
    project, directory, _, evidence = network
    later = NOW + timedelta(days=1)
    save_full_snapshot(
        directory,
        project,
        (evidence.model_copy(update={"collected_at": later}),),
        started_at=later,
    )
    assert "not in the current snapshot" in _call(network)
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


def test_boundary_cannot_be_a_vpc_instead_of_a_security_group(network, capture_renderer):
    _, _, candidate, _ = network
    candidate["boundaries"][0].update({"kind": "security-group", "label": VPC})
    result = _call(network)
    assert "boundaries[0]: citation 1: the citation does not identify" in result
    assert not capture_renderer


def test_region_boundary_cannot_name_a_saved_subnet(network, capture_renderer):
    _, directory, candidate, _ = network
    candidate["boundaries"][0]["label"] = SUBNET
    result = _call(network)
    assert "boundaries[0]: citation 1: a region boundary must name the cited AWS region" in result
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


def test_group_rule_reference_does_not_prove_a_security_group_boundary(network, capture_renderer):
    project, directory, candidate, subnet_evidence = network
    region = subnet_evidence.region
    key = "ec2/security_group_rules"
    rule = entry(key, region, [{"ReferencedGroupInfo": {"GroupId": "sg-0123abcd"}}])
    later = NOW + timedelta(days=1)
    evidence = tuple(e.model_copy(update={"collected_at": later}) for e in (subnet_evidence, rule))
    snapshot = save_full_snapshot(directory, project, evidence, started_at=later)
    snapshot = snapshot.replace(project.account_id, OWN_ALIAS)
    for element in (*candidate["components"], *candidate["connections"]):
        element["citations"] = [f"[[evidence:{snapshot}/{KEY}@{region}]]"]
    candidate["boundaries"][0].update(
        kind="security-group",
        label="sg-0123abcd",
        citations=[f"[[evidence:{snapshot}/{key}@{region}]]"],
    )
    result = _call(network)
    assert "boundaries[0]: citation 1: the citation does not identify" in result
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


def test_saved_security_group_and_attachment_support_boundary(network, capture_renderer):
    project, directory, candidate, subnet_evidence = network
    region = subnet_evidence.region
    group_id, interface_id = "sg-0123abcd", "eni-0123abcd"
    groups_key, eni_key = "inventory/ec2_security_groups", "ec2/network_interfaces"
    later = NOW + timedelta(days=1)
    groups = entry(groups_key, region, {"resources": [{"GroupId": group_id, "VpcId": VPC}]})
    inventory = save_full_snapshot(
        directory,
        project,
        (groups.model_copy(update={"collected_at": later}),),
        kind="inventory",
        started_at=later,
    )
    interface = {"NetworkInterfaceId": interface_id, "Groups": [{"GroupId": group_id}]}
    eni = entry(eni_key, region, [interface])
    later += timedelta(days=1)
    snapshot = save_full_snapshot(
        directory,
        project,
        (eni.model_copy(update={"collected_at": later}),),
        started_at=later,
        inventory_snapshot=inventory,
    )
    inventory_ref = inventory.replace(project.account_id, OWN_ALIAS)
    snapshot_ref = snapshot.replace(project.account_id, OWN_ALIAS)
    group_ref = f"[[evidence:{inventory_ref}/{groups_key}@{region}]]"
    eni_ref = f"[[evidence:{snapshot_ref}/{eni_key}@{region}]]"
    node = candidate["components"][0]
    node.update(label=interface_id, citations=[eni_ref])
    candidate["components"] = [node]
    candidate["connections"] = []
    boundary = candidate["boundaries"][0]
    boundary.update(
        kind="security-group", label=group_id, wraps=[node["id"]], citations=[group_ref]
    )
    result = _call(network)
    assert "boundaries[0]: the cited evidence does not show all boundary members" in result
    assert not capture_renderer
    assert not (directory / "diagrams").exists()
    boundary["citations"].append(eni_ref)
    assert "Diagram created:" in _call(network)
    (prepared,) = capture_renderer
    assert prepared["boundaries"] == [
        {"kind": "security-group", "label": group_id, "wraps": [node["id"]]}
    ]


def test_markings_have_visible_distinct_labels_and_legend(network, capture_renderer):
    _, _, candidate, _ = network
    first, second = candidate["components"]
    first.update(marking="inference", emphasis=False)
    second["marking"] = "auditor_statement"
    edge = candidate["connections"][0]
    edge.update(marking="inference", label="Expected link")
    for element in (first, second, edge):
        del element["citations"]
    assert "Diagram created" in _call(network)
    (prepared,) = capture_renderer
    assert [r["label"][:3] for r in prepared["components"]] == ["[I]", "[A]"]
    assert all(r["emphasis"] is True for r in prepared["components"])
    assert prepared["connections"][0]["label"] == "[I] Expected link"
    assert prepared["connections"][0]["emphasis"] is True
    assert "emphasis" not in prepared["boundaries"][0]
    assert prepared["cards"][0]["title"] == "Evidence status"
    assert prepared["cards"][0]["items"] == [
        "[I] Inference (not verified)",
        "[A] Auditor statement (not verified)",
    ]


def test_refusals_and_markings_follow_the_project_language(network, capture_renderer):
    project, directory, candidate, _ = network
    save_language(project.slug, "es", base=directory.parent)
    node = candidate["components"][0]
    del node["citations"]
    assert "falta una cita de instantánea" in _call(network)
    node["marking"] = "inference"
    assert "Diagrama creado:" in _call(network)
    (prepared,) = capture_renderer
    assert prepared["meta"]["locale"] == "es"
    assert prepared["cards"][0]["items"] == ["[I] Inferencia (no verificada)"]


def test_candidate_cannot_request_loading_external_assets(network, capture_renderer):
    _, directory, candidate, _ = network
    candidate["components"][0]["brand"] = "https://example.invalid/logo.svg"
    assert "remove links, brand assets and repository sources" in _call(network)
    assert not capture_renderer
    assert not (directory / "diagrams").exists()


def test_archify_validation_returns_repairable_refusal(network, monkeypatch):
    _, directory, _, _ = network

    def reject(*args):
        raise ArchifyRefused("layout/overlap: Move adjacent nodes farther apart.")

    monkeypatch.setattr(diagram_tools, "render_archify", reject)
    result = _call(network)
    assert "Repair the candidate" in result
    assert "layout/overlap: Move adjacent nodes farther apart." in result
    assert not (directory / "diagrams").exists()


@pytest.mark.parametrize("missing", ["archify", "node", "chrome"])
def test_missing_dependencies_refuse_without_fallback(network, monkeypatch, tmp_path, missing):
    _, directory, _, _ = network
    cli = tmp_path / "archify.mjs"
    monkeypatch.setenv("DRYSTONE_ARCHIFY", str(cli))
    if missing != "archify":
        cli.touch()
    monkeypatch.setattr(archify.shutil, "which", lambda _: None if missing == "node" else "node")

    class Process:
        returncode = 1

        def __init__(self, args, *, cwd, env, **kwargs):
            assert missing == "chrome"
            assert env["ARCHIFY_UPDATE_CHECK_DISABLED"] == "1"
            assert args[2:4] == ["finalize", "architecture"]
            assert Path(cwd, "candidate.json").is_file()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def communicate(self, **kwargs):
            return b'{"diagnostics":[{"code":"viewer/chrome-unavailable"}]}', None

    monkeypatch.setattr(archify.subprocess, "Popen", Process)
    assert "Install Archify, Node.js and Chrome or Chromium" in _call(network)
    assert not (directory / "diagrams").exists()


def test_output_cannot_escape_through_project_symlink(network, capture_renderer, tmp_path):
    _, directory, _, _ = network
    destination = tmp_path / "elsewhere"
    destination.mkdir()
    (directory / "diagrams").symlink_to(destination, target_is_directory=True)
    assert "no diagram was saved" in _call(network)
    assert not list(destination.iterdir())
