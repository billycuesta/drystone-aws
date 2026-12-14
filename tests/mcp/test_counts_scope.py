"""Counts and collection limits in saved project item pages."""

import pytest

from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    "language, phrase",
    [
        ("en", "No metric filters were found"),
        ("es", "No se encontraron filtros de métricas"),
    ],
)
def test_collected_empty_filters_are_not_a_collection_gap(tmp_path, language, phrase):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(
        directory,
        project,
        [
            entry("ec2/network_interfaces", "us-east-1", [{"VpcId": "vpc-test"}]),
            entry("ec2/vpc_endpoints", "us-east-1", []),
            entry("cloudwatch/metric_filters", "us-east-1", []),
        ],
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    first = call_server_tool(server, "phase_facts", item_id="3.9")
    assert phrase in first, first
    assert "cloudwatch/metric_filters@us-east-1]]" in first


@pytest.mark.parametrize(
    "language, phrase, outside",
    [
        ("en", "exclude AWS-created default network resources", "default VPCs outside"),
        ("es", "excluyen los recursos de red predeterminados", "VPC predeterminadas fuera"),
    ],
)
def test_inventory_and_network_counts_disclose_default_resources(
    tmp_path, language, phrase, outside
):
    from datetime import timedelta

    from tests.mcp.test_reading import NOW

    enabled = make_project(language=language, regions=("us-east-1", "us-west-2"))
    directory = create_project(enabled, base=tmp_path)
    stock = save_full_snapshot(
        directory,
        enabled,
        [
            entry(
                "inventory/regions",
                "global",
                [
                    {"RegionName": region, "OptInStatus": "opt-in-not-required"}
                    for region in enabled.regions
                ],
            ),
            *[
                entry(
                    "inventory/ec2_vpcs",
                    region,
                    {"count": 1, "resources": [{"VpcId": f"vpc-{region}", "IsDefault": True}]},
                )
                for region in enabled.regions
            ],
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    confirmed = make_project(language=language, regions=("us-east-1",))
    save_full_snapshot(
        directory,
        confirmed,
        [
            entry("ec2/vpcs", "us-east-1", [{"VpcId": "vpc-own", "IsDefault": False}]),
        ],
        inventory_snapshot=stock,
    )
    server = build_server(enabled.slug, base=tmp_path)
    for item in ("1.4", "1.5"):
        text = call_server_tool(server, "phase_facts", item_id=item)
        assert phrase in text if item == "1.4" else outside in text
        assert "inventory/ec2_vpcs@us-west-2]]" in text


@pytest.mark.parametrize(
    "language, phrase",
    [
        ("en", "inventory outside the confirmed scope"),
        ("es", "inventario fuera del alcance confirmado"),
    ],
)
def test_compute_item_summaries_state_outside_inventory(tmp_path, language, phrase):
    from datetime import timedelta

    from tests.mcp.test_reading import NOW

    enabled = make_project(language=language, regions=("us-east-1", "us-west-2"))
    directory = create_project(enabled, base=tmp_path)
    keys = ("ec2_instances", "lambda_functions", "ecr_repositories", "ecs_clusters", "eks_clusters")
    stock = save_full_snapshot(
        directory,
        enabled,
        [
            entry(f"inventory/{key}", region, {"count": 0, "resources": []})
            for region in enabled.regions
            for key in keys
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    confirmed = make_project(language=language, regions=("us-east-1",))
    save_full_snapshot(directory, confirmed, [], inventory_snapshot=stock)
    server = build_server(enabled.slug, base=tmp_path)
    for item in ("6.1", "6.3", "6.5", "6.6", "6.7", "6.8", "6.10", "6.11"):
        text = call_server_tool(server, "phase_facts", item_id=item)
        assert phrase in text, item
        assert "inventory/ec2_instances@us-west-2]]" in text, text


@pytest.mark.parametrize(
    "language, phrase",
    [
        ("en", "Origin bypass not determined"),
        ("es", "No se determina la elusión"),
    ],
)
def test_edge_count_declares_unreadable_source(tmp_path, language, phrase):
    from tests.facts.test_edge_protection import CF, edge_fixture

    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    rows = edge_fixture()
    save_full_snapshot(
        directory,
        project,
        [entry(key, region, data) for (key, region), data in rows.items() if key != CF],
    )
    server = build_server(project.slug, base=tmp_path)
    text = call_server_tool(server, "phase_facts", item_id="2.10")
    assert phrase in text
    assert ("not determined" if language == "en" else "no determinado") in text
