"""Phase 2.9 renders external-access summaries collected from AWS-shaped responses."""

import pytest

from tests.collect.aws.test_accessanalyzer_findings import (
    ANALYZERS,
    FINDINGS,
    PARTNER,
    _saved,
    stub_snapshot,
)
from tests.collect.aws.test_s3_destinations import EAST, WEST
from tests.mcp.test_managed_exposure_phase import start
from tests.mcp.test_reading import call_server_tool


@pytest.mark.parametrize(
    ("language", "public", "external", "principals", "actions", "no_analyzer"),
    [
        (
            "en",
            "public access",
            "non-public external access",
            "principals",
            "actions",
            "no active external access analyzer",
        ),
        (
            "es",
            "acceso público",
            "acceso externo no público",
            "entidades principales",
            "acciones",
            "no hay un analizador de acceso externo activo",
        ),
    ],
)
def test_collected_findings_render_per_resource_paged_and_cited(
    tmp_path, language, public, external, principals, actions, no_analyzer
):
    collection = tmp_path / "collection"
    collection.mkdir()
    root, _ = stub_snapshot(collection, include_analyzers=True, extra=65)
    sources = {
        region: {key: _saved(root, key, region)["data"] for key in (ANALYZERS, FINDINGS)}
        for region in (WEST, EAST)
    }
    _, server = start(tmp_path, language, sources, (WEST, EAST))
    first = call_server_tool(server, "phase_facts", item_id="2.9", region=WEST)
    for bucket, access, principal in (
        ("public-assets", public, "*"),
        ("shared-assets", external, PARTNER),
    ):
        lines = [line for line in first.splitlines() if bucket in line]
        assert any(f"arn:aws:s3:::{bucket}" in line and access in line for line in lines)
        shown = (
            ("cuenta externa A" if language == "es" else "external account A")
            if principal == PARTNER
            else principal
        )
        assert any(f"{principals}: AWS={shown}" in line for line in lines)
        assert any(f"{actions}: s3:GetObject" in line for line in lines)
    assert "inactive-assets" not in first
    second = call_server_tool(server, "phase_facts", item_id="2.9", region=WEST, page=2)
    assert "arn:aws:s3:::zzz-" in second and "public-assets" not in second
    for page in (first, second):
        assert f"/{ANALYZERS}@{WEST}" in page and f"/{FINDINGS}@{WEST}" in page
    east = call_server_tool(server, "phase_facts", item_id="2.9", region=EAST)
    assert no_analyzer in east and f"/{ANALYZERS}@{EAST}" in east and "public-assets" not in east
