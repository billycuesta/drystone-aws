"""Phase 8 closure texts reflect delivered paths and remaining limits."""

import pytest

from drystone.phases.loader import get_phase
from tests.mcp.test_data_store_inventory import EAST, regions, review


@pytest.mark.parametrize("language", ["en", "es"])
def test_phase_eight_script_describes_delivered_scope(tmp_path, language):
    _, _, tool, _ = review(tmp_path, language, [regions(EAST)])
    script = tool("phase_start", phase_id=8)
    assert ("end-to-end" if language == "en" else "extremo a extremo") in script
    assert ("minimum cut" if language == "en" else "corte mínimo") in script.lower()
    assert "8.10" in script and "8.11" in script and "9.10" in script
    assert ("6 links" if language == "en" else "6 enlaces") in script
    assert ("another account" if language == "en" else "otra cuenta") in script
    assert ("likelihood" if language == "en" else "probabilidad") in script.lower()
    assert ("deduced" if language == "en" else "deducido") in script.lower()
    assert ("truncat" if language == "en" else "truncad") in tool(
        "phase_facts", item_id="8.8"
    ).lower()


def test_catalog_describes_delivered_phase_eight():
    phase = get_phase("phase-8")
    assert "end-to-end" in phase.objective
    assert "confirmed" in phase.milestone
    assert len(phase.items) == 9
    assert all(item.evidence and item.background for item in phase.items)
