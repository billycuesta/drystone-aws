"""Saved confirmed links are inspected without executing an attack."""

from hashlib import sha256

import pytest

from drystone.facts.attack_paths import manual_path_id
from drystone.logbook.store import append
from drystone.project.snapshots import current_snapshot
from tests.mcp.attack_path_support import supported_network


@pytest.mark.parametrize("language", ["en", "es"])
def test_link_action_and_deduced_near_miss(tmp_path, language):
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
    append(directory, {"type": "phase_started", "phase_id": "phase-8"})
    append(
        directory,
        {
            "type": "phase_closed",
            "phase_id": "phase-8",
            "verdict": "partial",
            "reason": "reviewed",
        },
    )
    summary = tool("phase_facts", item_id="9.10")
    assert "1" in summary
    detail = tool("phase_facts", item_id="9.10", page=2)
    assert "network" in detail
    assert "user:person1" not in detail
    assert "[[evidence:" in detail
