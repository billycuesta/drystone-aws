from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_segmentation_endpoints_environments_inspection import (
    DNS,
    EAST,
    ENDPOINTS,
    ENIS,
    FULL_SNAPSHOT_SERVICES,
    NFW,
    VPCS,
)
from tests.facts.test_tables import NOW, entry
from tests.mcp.test_reading import call_server_tool, clean_read, save_full_snapshot
from tests.mcp.test_segmentation_phase import prepared
from tests.mcp.test_workload_roles import save_inventory
from tests.project.test_project_store import make_project


@pytest.mark.parametrize(
    ("language", "summary", "observation", "inference", "limits"),
    [
        ("en", "Summary", "Observation", "Inference", "Rules are not interpreted"),
        ("es", "Resumen", "Observación", "Inferencia", "No se interpretan las reglas"),
    ],
)
def test_new_network_facts_use_linked_inventory_and_propose_only(
    tmp_path, language, summary, observation, inference, limits
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    bucket = entry(
        "inventory/s3_buckets", "global", {"count": 1, "resources": [{"Name": "test-bucket"}]}
    )
    inventory = save_inventory(directory, project, bucket)
    rows = {
        VPCS: [{"VpcId": "vpc-a", "Tags": [{"Key": "Env", "Value": "PRO"}]}],
        ENIS: [{"VpcId": "vpc-a", "NetworkInterfaceId": "eni-one"}],
        ENDPOINTS: [
            {
                "VpcId": "vpc-a",
                "VpcEndpointId": "vpce-open",
                "ServiceName": f"com.amazonaws.{EAST}.kms",
                "VpcEndpointType": "Interface",
            }
        ],
        NFW: [],
        DNS: [{"VpcId": "vpc-a", "FirewallRuleGroupId": "group-a", "Status": "COMPLETE"}],
    }
    save_full_snapshot(
        directory,
        project,
        [entry(key, EAST, data) for key, data in rows.items()],
        inventory_snapshot=inventory,
    )
    later = NOW + timedelta(days=1)
    save_full_snapshot(
        directory,
        project,
        [bucket.model_copy(update={"data": {"count": 0, "resources": []}, "collected_at": later})],
        kind="inventory",
        started_at=later,
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id=3)
    log = read_logbook(directory)
    (state,) = log.findings().values()
    assert state.undecided and state.proposal.category == "endpoint_full_access_policy"
    assert state.proposal.severity == "low" and state.proposal.item_id == "3.9"
    assert not log.by_type("finding")
    for item, expected in (
        (
            "3.9",
            (
                observation,
                "vpce-open",
                f"com.amazonaws.{EAST}.s3",
                f"{inventory}/inventory/s3_buckets@global",
            ),
        ),
        ("3.10", (inference, "Env=PRO")),
        ("3.11", ("group-a", "COMPLETE")),
    ):
        opts = {"item_id": item, "vpc": "vpc-a", "region": EAST}
        first = clean_read(call_server_tool(server, "phase_facts", detail=True, **opts))
        details = clean_read(call_server_tool(server, "phase_facts", page=2, detail=True, **opts))
        assert summary in first and "[[evidence:" in first
        assert all(value in details for value in (*expected, "[[evidence:"))
        assert "vpc-a" not in call_server_tool(
            server, "phase_facts", **(opts | {"vpc": "vpc-b", "page": 2})
        )
        if item == "3.11":
            assert limits in first


@pytest.mark.parametrize(
    ("language", "observed", "always", "unclassified", "gaps"),
    [
        (
            "en",
            "service evidenced",
            "always available",
            "unclassified; examined tag or name",
            "missing or inconclusive evidence",
        ),
        (
            "es",
            "servicio respaldado por evidencia",
            "siempre disponible",
            "sin clasificar; etiqueta o nombre examinado",
            "evidencia ausente o no concluyente",
        ),
    ],
)
def test_phase_3_cites_full_snapshot_service_usage_and_shows_unclassified_hint(
    tmp_path, language, observed, always, unclassified, gaps
):
    server, directory = prepared(
        tmp_path,
        {
            VPCS: [{"VpcId": "vpc-a", "Tags": [{"Key": "Name", "Value": "Example_VPC"}]}],
            ENIS: [{"VpcId": "vpc-a"}],
            ENDPOINTS: [],
            **{key: data for key, data in FULL_SNAPSHOT_SERVICES.values()},
        },
        language=language,
    )
    snapshot = read_logbook(directory).by_type("snapshot_collected")[0].entry.snapshot
    call_server_tool(server, "phase_start", phase_id=3)
    opts = {"vpc": "vpc-a", "region": EAST}
    first = clean_read(call_server_tool(server, "phase_facts", item_id="3.9", **opts))
    details = clean_read(call_server_tool(server, "phase_facts", item_id="3.9", page=2, **opts))
    (coverage,) = [line for line in first.splitlines() if f"{gaps}:" in line]
    for service, (key, _) in FULL_SNAPSHOT_SERVICES.items():
        assert f"{observed}: com.amazonaws.{EAST}.{service}." in details
        assert f"[[evidence:{snapshot}/{key}@{EAST}]]" in details
        assert key not in coverage
    assert "inventory/sqs_queues" in coverage
    assert f"com.amazonaws.{EAST}.sts: {always}" in details
    assert "inventory/sts" not in first + details
    environment = clean_read(
        call_server_tool(server, "phase_facts", item_id="3.10", page=2, **opts)
    )
    assert f"vpc-a: {unclassified}: Name=Example_VPC." in environment
    assert f"[[evidence:{snapshot}/{VPCS}@{EAST}]]" in environment


@pytest.mark.parametrize(
    ("language", "full", "restricted", "unknown"),
    [
        ("en", "full access", "no unconditional wildcard grant found", "Unknown"),
        (
            "es",
            "acceso completo",
            "no se encontró un permiso global sin condiciones",
            "Desconocido",
        ),
    ],
)
def test_endpoint_policy_verdicts_render_separately_and_only_yes_is_proposed(
    tmp_path, language, full, restricted, unknown
):
    allow = {"Effect": "Allow", "Principal": {"AWS": ["123456789012", "*"]}, "Action": ["*:*"]}
    policies = {
        "vpce-open": allow,
        "vpce-restricted": allow | {"Action": "s3:GetObject"},
        "vpce-unsupported": {"Effect": "Allow", "Principal": "*", "NotAction": "s3:GetObject"},
        "vpce-malformed": allow | {"Action": ["*", 1]},
    }
    server, directory = prepared(
        tmp_path,
        {
            ENIS: [{"VpcId": "vpc-a"}],
            ENDPOINTS: [
                {
                    "VpcId": "vpc-a",
                    "VpcEndpointId": endpoint,
                    "ServiceName": f"com.amazonaws.{EAST}.s3",
                    "VpcEndpointType": "Gateway",
                    "PolicyDocument": {"Statement": statement},
                }
                for endpoint, statement in policies.items()
            ],
        },
        language=language,
    )
    call_server_tool(server, "phase_start", phase_id=3)
    opts = {"item_id": "3.9", "vpc": "vpc-a", "region": EAST, "page": 2}
    details = call_server_tool(server, "phase_facts", **opts)
    for endpoint, verdict in zip(policies, (full, restricted, unknown, unknown), strict=True):
        (row,) = [line for line in details.splitlines() if f"{endpoint} (Gateway)" in line]
        assert row.endswith(f": {verdict}.")
    assert f"/{ENDPOINTS}@{EAST}]]" in details
    log = read_logbook(directory)
    (state,) = log.findings().values()
    assert state.undecided and state.proposal.category == "endpoint_full_access_policy"
    assert "vpce-open" in state.proposal.description
    assert all(
        endpoint not in state.proposal.description
        for endpoint in policies
        if endpoint != "vpce-open"
    )
    assert not log.by_type("finding")


def test_inspection_pages_keep_all_associations_and_citations(tmp_path):
    groups = [f"rslvr-frg-{index:04d}" for index in range(90)]
    server, _ = prepared(
        tmp_path,
        {
            VPCS: [{"VpcId": "vpc-a"}],
            DNS: [
                {"VpcId": "vpc-a", "FirewallRuleGroupId": group, "Status": "COMPLETE"}
                for group in reversed(groups)
            ],
        },
        language="en",
    )
    call_server_tool(server, "phase_start", phase_id=3)
    opts = {"item_id": "3.11", "region": EAST, "vpc": "vpc-a"}
    first = call_server_tool(server, "phase_facts", **opts)
    total = int(first.splitlines()[0].rsplit(" ", 1)[-1])
    assert total > 2 and "Details start on page 2" in first and groups[0] not in first
    pages = [
        call_server_tool(server, "phase_facts", **opts, page=page) for page in range(2, total + 1)
    ]
    assert all(len(page) <= 4096 and f"/{DNS}@{EAST}]]" in page for page in pages)
    rendered = "\n".join(pages)
    assert all(rendered.count(group) == 1 for group in groups)
    assert sorted(groups, key=rendered.index) == groups
