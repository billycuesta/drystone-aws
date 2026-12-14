"""Manual paths cannot launder unrelated citations or account prose into reports."""

from hashlib import sha256

import pytest

from drystone.facts.attack_paths import manual_path_id
from drystone.logbook.store import LogbookError, append, read_logbook
from drystone.mcp.reading import _phase_script
from drystone.phases.loader import get_phase
from drystone.project.snapshots import current_snapshot
from drystone.project.store import load_project
from tests.mcp.attack_path_support import supported_network


@pytest.mark.parametrize("language", ["en", "es"])
def test_unrelated_existing_key_is_deduced_and_not_reported_as_verified(tmp_path, language):
    directory, tool, link = supported_network(tmp_path, language)
    # This key exists in the same snapshot and region but does not support reachability.
    forged = link.model_copy(update={"evidence": ("inventory/ec2_instances",)})
    snapshot = current_snapshot(directory)
    origin = snapshot[("inventory/ec2_instances", link.region)][1]
    fingerprint = sha256(f"{origin}/inventory/ec2_instances@{link.region}".encode()).hexdigest()
    payload = {
        "type": "attack_path",
        "text": "candidate",
        "origin": "auditor",
        "confirmed_by_auditor": True,
        "path_id": manual_path_id(forged.source, forged.target, (forged,)),
        "state": "considered",
        "reason": "reviewed",
        "evidence_fingerprint": fingerprint,
        "manual_links": [forged.model_dump(mode="json")],
    }
    saved = append(directory, payload)
    assert saved.manual_links[0].status == "deduced"
    assert saved.path_id != payload["path_id"]
    detail = tool("phase_facts", item_id="8.8", page=2)
    assert saved.path_id in detail and "deduced" in detail
    assert "0" in tool("phase_facts", item_id="8.9")
    with pytest.raises(LogbookError):
        append(directory, {**payload, "state": "confirmed"})
    append(directory, {"type": "phase_started", "phase_id": "phase-8"})
    append(
        directory,
        {"type": "phase_closed", "phase_id": "phase-8", "verdict": "partial", "reason": "reviewed"},
    )
    assert "0" in tool("phase_facts", item_id="9.10")


@pytest.mark.parametrize("language", ["en", "es"])
def test_manual_privacy_at_ingestion_and_in_all_pages(tmp_path, language):
    directory, tool, link = supported_network(tmp_path, language)
    snapshot = current_snapshot(directory)
    fingerprint = sha256(
        "|".join(
            sorted(
                f"{snapshot[(key, link.region)][1]}/{key}@{link.region}" for key in link.evidence
            )
        ).encode()
    ).hexdigest()
    payload = {
        "type": "attack_path",
        "text": "reviewed",
        "origin": "auditor",
        "confirmed_by_auditor": True,
        "path_id": manual_path_id(link.source, link.target, (link,)),
        "state": "confirmed",
        "reason": "reviewed",
        "evidence_fingerprint": fingerprint,
        "manual_links": [link.model_dump(mode="json")],
    }
    for value in ("alice@example.org", "192.0.2.3", "111111111111", "secret password token"):
        for field in ("text", "reason", "severity", "depends_on"):
            with pytest.raises(LogbookError):
                append(directory, {**payload, field: [value] if field == "depends_on" else value})
        with pytest.raises(LogbookError):
            contaminated = link.model_copy(update={"source": "role:" + value})
            append(
                directory,
                {
                    **payload,
                    "path_id": manual_path_id(
                        contaminated.source, contaminated.target, (contaminated,)
                    ),
                    "manual_links": [contaminated.model_dump(mode="json")],
                },
            )
    saved = append(directory, payload)
    assert saved.path_id.startswith("am-")
    assert all(
        node.startswith("inv:")
        for step in saved.manual_links
        for node in (step.source, step.target)
    )
    append(directory, {"type": "phase_started", "phase_id": "phase-8"})
    append(
        directory,
        {"type": "phase_closed", "phase_id": "phase-8", "verdict": "partial", "reason": "reviewed"},
    )
    for item in ("8.8", "8.9", "9.10"):
        output = "\n".join(tool("phase_facts", item_id=item, page=page) for page in range(2, 8))
        assert saved.path_id in output
        assert all(
            value not in output
            for value in ("alice@example.org", "192.0.2.3", "111111111111", "secret password token")
        )
    assert saved.path_id in str(read_logbook(directory).by_type("attack_path"))
    project = load_project(directory.name, base=directory.parent)
    script = _phase_script(directory, get_phase("phase-9"), project.account_id)
    requirement = (
        "required once phase 8 is closed"
        if language == "en"
        else "obligatorio una vez cerrada la fase 8"
    )
    assert "9.10 |" in script and f"| {requirement} |" in script
