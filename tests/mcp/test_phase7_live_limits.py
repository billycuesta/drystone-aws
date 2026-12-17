"""Regression checks for live phase 7 limit discrepancies, through the MCP tool."""

from datetime import timedelta

import pytest

from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.project.store import create_project
from tests.mcp.test_data_store_inventory import EAST, WEST, buckets, regional, regions
from tests.mcp.test_managed_secrets import SECRETS, saved_read, secret
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    make_project,
    save_full_snapshot,
    unalias,
    without_long_read_notice,
)


def first_pages(tmp_path, language, full, enabled):
    project = make_project(account_id="000000000000", language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    inventory = save_full_snapshot(
        directory,
        project,
        [*enabled, buckets(), *regional(EAST), *regional(WEST)],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    save_full_snapshot(directory, project, full, inventory_snapshot=inventory)
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id="phase-1")
    return {
        item.id: without_long_read_notice(
            unalias(
                call_server_tool(server, "phase_facts", item_id=item.id, page=1), "000000000000"
            )
        )
        for item in get_phase("phase-7").items
    }, inventory


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("collected", [False, True])
def test_phase7_source_limits_keep_their_status_after_privacy_masking(
    tmp_path, language, collected
):
    full = [saved_read(SECRETS, [secret("synthetic-example")])] if collected else []
    pages, _ = first_pages(tmp_path, language, full, [regions(EAST, WEST)])
    for item, page in pages.items():
        for line in page.splitlines():
            if any(word in line.lower() for word in ("limit", "límite", "brecha", "carencia")):
                assert "<secret:" not in line, (item, line)

    es = language == "es"
    prefix = "Límites para" if es else "Limits for"
    status = "No recopilada" if es else "Not collected"
    missing_count = 1 if collected else 2
    assert f"{prefix} [{SECRETS}]: {status}={missing_count}." in pages["7.6"]


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["partial", "complete", "missing", "malformed"])
def test_phase7_enabled_regional_coverage_agrees_on_page_one(tmp_path, language, case):
    # The inventory lists and covers both regions; the full capture may cover only one.
    full = [saved_read(SECRETS, [], region=WEST)] if case == "complete" else []
    enabled = [] if case == "missing" else [regions(EAST, EAST if case == "malformed" else WEST)]
    pages, inventory = first_pages(tmp_path, language, full, enabled)
    es = language == "es"
    label = "Estado de la cobertura regional habilitada" if es else "Enabled regional coverage"
    expected = {
        "partial": ("Partial evidence", "Evidencia parcial"),
        "complete": ("Collected", "Recopilada"),
        "missing": ("Not collected", "No recopilada"),
        "malformed": ("Malformed evidence", "Evidencia no válida"),
    }[case][es]
    for item in ("7.3", "7.4", "7.6", *sorted(pages.keys() - {"7.3", "7.4", "7.6"})):
        page = pages[item]
        row = next((line for line in page.splitlines() if line.startswith(f"{label}:")), "")
        assert row.startswith(f"{label}: {expected}."), (item, row)
        if enabled:
            assert f"[[evidence:{inventory}/inventory/regions@global]]" in row
