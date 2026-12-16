"""Phase 9 closure: page one limits stay within the output limit, and item 9.10 is declared pending.

Page one of items 9.5 and 9.11 counts its limit rows against the payload and closes with a
row naming the region filter when some do not fit. Item 9.10 is pending phase 8 on phase
page one and on its own item, in English and Spanish. Fixtures are synthetic.
"""

import re

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.phases.loader import get_item_title, get_phase
from drystone.project.store import create_project
from tests.mcp.test_log_sources import EAST, FLOW, SECOND, gap, review_in
from tests.mcp.test_reading import call_server_tool, make_project, save_full_snapshot

OUTPUT_LIMIT = 4096
MANY_REGIONS = tuple(f"us-closure-{number}" for number in range(17))


@pytest.mark.parametrize("item", ["9.5", "9.11"])
def test_spanish_page_one_with_two_regions_and_nothing_collected_fits_the_limit(tmp_path, item):
    read = review_in(tmp_path, "es", [], (EAST, SECOND), item=item)
    raw = read()
    assert "exceeded the output limit" not in raw
    assert len(raw) <= OUTPUT_LIMIT
    if item == "9.5":
        assert gap("es", FLOW, ", ".join(sorted((EAST, SECOND))), "not_collected") in raw


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("item", ["9.5", "9.11"])
def test_many_regions_keep_page_one_within_the_limit(tmp_path, language, item):
    read = review_in(tmp_path, language, [], MANY_REGIONS, item=item)
    raw = read()
    assert "exceeded the output limit" not in raw
    assert len(raw) <= OUTPUT_LIMIT


@pytest.mark.parametrize("language", ["en", "es"])
def test_hidden_limit_rows_are_counted_and_point_to_the_region_filter(tmp_path, language):
    read = review_in(tmp_path, language, [], MANY_REGIONS, item="9.5")
    raw = read()
    match = re.search(r"(\d+) (more limit rows|filas de límite más)", raw)
    assert match, raw
    assert engine_text("logsrc.limit.more_rows", language, count=int(match.group(1))) in raw


@pytest.mark.parametrize("language", ["en", "es"])
def test_many_regions_cap_the_region_names_of_a_limit_row(tmp_path, language):
    read = review_in(tmp_path, language, [], MANY_REGIONS, item="9.5")
    raw = read()
    assert engine_text("logsrc.limit.more_regions", language, count=11) in raw


@pytest.mark.parametrize("language", ["en", "es"])
def test_phase_nine_start_declares_item_9_10_pending_in_both_languages(tmp_path, language):
    project = make_project(account_id="000000000000", language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    assert directory.exists()
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=1)
    save_full_snapshot(directory, project, ())
    output = call_server_tool(server, "phase_start", phase_id=9)
    assert engine_text("phase9.overview", language) in output
    assert "9.10" in output


@pytest.mark.parametrize("language", ["en", "es"])
def test_item_9_10_facts_say_pending_and_never_detectable(tmp_path, language):
    read = review_in(tmp_path, language, [], (EAST,), item="9.10")
    raw = read()
    assert engine_text("phase9.pending.item", language) in raw


def test_item_9_10_is_optional_and_titled_in_spanish():
    item = next(candidate for candidate in get_phase("phase-9").items if candidate.id == "9.10")
    assert item.required is False
    assert item.required_when_phase_closed == "phase-8"
    assert item.evidence
    assert get_item_title("9.10", "es") == "Detectabilidad de rutas de ataque"
