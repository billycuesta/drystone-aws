"""Item 9.1 to 9.12 page one with enabled regions outside the confirmed snapshot scope.

Live check defect: 17 enabled regions, 2 in the confirmed full snapshot. Out-of-scope
regions must be one limit row per item, never unknown rows, and must not block findings
for the in-scope regions. Synthetic fixtures only.
"""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_backups_and_recovery import BUCKET, EAST, INVENTORY, WEST, listing, saved
from tests.mcp.test_detection_coverage import GUARD, detectors, healthy, instances
from tests.mcp.test_log_protection import protection_rows
from tests.mcp.test_log_trails import full_rows, main_trail, proposals
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot

OUTSIDE = tuple(f"zz-synth-{n}" for n in range(1, 16))
ENABLED = (EAST, WEST, *OUTSIDE)
ITEMS = ("9.1", "9.2", "9.3", "9.4", "9.5", "9.6", "9.7", "9.8", "9.9", "9.11", "9.12")
PAGE_LIMIT = 4096


def start(tmp_path, language, rows):
    enabled = make_project(language=language, regions=ENABLED)
    directory = create_project(enabled, base=tmp_path)
    inventoried = [
        saved(
            INVENTORY,
            "global",
            [{"RegionName": region, "OptInStatus": "opt-in-not-required"} for region in ENABLED],
            "ec2:DescribeRegions",
        ),
        saved(
            "inventory/s3_buckets", "global", listing(BUCKET, field="Name"), "s3:ListAllMyBuckets"
        ),
    ]
    stock = save_full_snapshot(
        directory, enabled, inventoried, kind="inventory", started_at=NOW - timedelta(days=1)
    )
    confirmed = make_project(language=language, regions=(EAST, WEST))
    save_full_snapshot(directory, confirmed, rows, inventory_snapshot=stock)
    server = build_server(enabled.slug, base=tmp_path)

    def tool(name, **kwargs):
        return call_server_tool(server, name, **kwargs)

    tool("phase_start", phase_id=1)
    tool("phase_start", phase_id=9)

    def read(item_id="9.1", **kwargs):
        return tool("phase_facts", item_id=item_id, **kwargs)

    return directory, read


@pytest.mark.parametrize("language", ["en", "es"])
def test_every_phase9_page_one_fits_the_limit_with_out_of_scope_regions(tmp_path, language):
    _, read = start(tmp_path, language, full_rows())
    for item_id in ITEMS:
        text = read(item_id=item_id)
        assert f"{item_id} |" in text, item_id
        assert len(text) <= PAGE_LIMIT, item_id


@pytest.mark.parametrize("language", ["en", "es"])
def test_out_of_scope_regions_are_one_limit_row_and_never_unknown_rows(tmp_path, language):
    _, read = start(tmp_path, language, full_rows())
    text = read(item_id="9.6")
    assert "9 more" in text or "9 más" in text
    assert text.count("zz-synth-") <= 6
    expected = (
        "outside the confirmed snapshot scope"
        if language == "en"
        else "fuera del alcance confirmado"
    )
    assert expected in text.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_in_scope_trail_finding_is_proposed_with_out_of_scope_regions(tmp_path, language):
    rows = full_rows(main=main_trail(IsLogging=False))
    directory, read = start(tmp_path, language, rows)
    read()
    findings = proposals(directory)
    assert findings and all(entry.severity == "high" for entry in findings)


@pytest.mark.parametrize("language", ["en", "es"])
def test_in_scope_gap_still_blocks_findings_and_is_shown(tmp_path, language):
    rows = full_rows(main=main_trail(IsLogging=False), west_coverage_status="error")
    directory, read = start(tmp_path, language, rows)
    text = read()
    assert WEST in text
    assert not proposals(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_6_summary_counts_regions_in_scope_not_enabled_regions(tmp_path, language):
    _, read = start(tmp_path, language, full_rows())
    text = read(item_id="9.6")
    if language == "en":
        assert "Summary: 2 regions in scope |" in text
    else:
        assert "Resumen: 2 regiones en el alcance |" in text
    assert "2 enabled regions" not in text and "2 regiones habilitadas" not in text


def item_proposals(directory, item_id):
    return [
        state.proposal
        for state in read_logbook(directory).findings().values()
        if state.proposal and state.proposal.item_id == item_id
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_in_scope_protection_finding_is_proposed_with_out_of_scope_regions(tmp_path, language):
    directory, read = start(tmp_path, language, protection_rows(validation=False))
    read(item_id="9.3")
    findings = item_proposals(directory, "9.3")
    assert len(findings) == 1 and findings[0].severity == "medium"


@pytest.mark.parametrize("language", ["en", "es"])
def test_in_scope_detection_gap_is_proposed_with_out_of_scope_regions(tmp_path, language):
    entries = [entry for entry in healthy(EAST) if entry.key != GUARD]
    entries.append(detectors(None, region=EAST))
    entries.append(instances(2, region=EAST))
    entries.append(detectors(None, region=WEST))
    entries.append(instances(0, region=WEST))
    directory, read = start(tmp_path, language, [*entries, *healthy(WEST)[1:]])
    text = read(item_id="9.6")
    findings = item_proposals(directory, "9.6")
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert EAST in findings[0].description
    assert len(text) <= PAGE_LIMIT
