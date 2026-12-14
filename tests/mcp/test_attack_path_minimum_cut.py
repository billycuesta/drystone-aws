"""8.9: only current, auditor-confirmed supported paths contribute to repair leads."""

from hashlib import sha256

import pytest

from drystone.facts.attack_paths import manual_path_id
from drystone.logbook.store import append
from drystone.project.snapshots import current_snapshot
from tests.mcp.attack_path_support import supported_network
from tests.mcp.test_data_store_inventory import review


@pytest.mark.parametrize("language", ["en", "es"])
def test_minimum_cut_shared_fix_and_near_misses(tmp_path, language):
    directory, tool, link = supported_network(tmp_path, language)
    snapshot = current_snapshot(directory)
    fingerprint = sha256(
        "|".join(
            sorted(
                f"{snapshot[(key, link.region)][1]}/{key}@{link.region}" for key in link.evidence
            )
        ).encode()
    ).hexdigest()
    append(
        directory,
        {
            "type": "attack_path",
            "text": "reviewed",
            "origin": "auditor",
            "confirmed_by_auditor": True,
            "path_id": manual_path_id(link.source, link.target, (link,)),
            "state": "confirmed",
            "reason": "reviewed",
            "evidence_fingerprint": fingerprint,
            "manual_links": [link.model_dump(mode="json")],
        },
    )
    summary = tool("phase_facts", item_id="8.9")
    assert ("Confirmed" if language == "en" else "Confirmadas") in summary
    assert "1" in summary
    detail = tool("phase_facts", item_id="8.9", page=2)
    assert f"{link.source} -> {link.target}" in detail
    assert "user:three" not in detail
    assert "[[evidence:" in detail
    assert "1" in detail
    assert f"{link.source} -> {link.target}" not in tool(
        "phase_facts", item_id="8.9", page=2, identity="user:three"
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_detectability_waits_for_phase_eight_and_has_no_path_reason(tmp_path, language):
    directory, _, tool, _ = review(tmp_path, language, [], mode="legacy")
    assert "9.10" in tool("phase_facts", item_id="9.10")
    append(directory, {"type": "phase_started", "phase_id": "phase-8"})
    append(
        directory,
        {"type": "phase_closed", "phase_id": "phase-8", "verdict": "partial", "reason": "reviewed"},
    )
    output = tool("phase_facts", item_id="9.10")
    assert (
        "no confirmed paths" if language == "en" else "ninguna ruta confirmada"
    ) in output.lower()
