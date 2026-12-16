"""Previously saved judgements remain visible but never become verified paths."""

import json
from hashlib import sha256

import pytest

from drystone.logbook.store import append, read_logbook
from tests.mcp.attack_path_support import supported_network


@pytest.mark.parametrize("language", ["en", "es"])
def test_legacy_manual_judgement_is_visible_but_unverified(tmp_path, language):
    directory, tool, link = supported_network(tmp_path, language)
    old_id = "ap-" + sha256(f"{link.source}|{link.target}|{link.type}".encode()).hexdigest()[:16]
    saved = append(
        directory,
        {
            "type": "attack_path",
            "text": "candidate",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    row = saved.model_dump(mode="json")
    row.pop("validation_version")  # Pre-restriction records had no validation marker.
    row.update(
        text="Legacy alice@example.org 192.0.2.3 AKIAABCDEFGHIJKLMNOP",  # gitleaks:allow
        reason=(
            "Auditor confirmed alice@example.org 192.0.2.3 AKIAABCDEFGHIJKLMNOP"  # gitleaks:allow
        ),
        path_id=old_id,
        state="confirmed",
        evidence_fingerprint="a" * 64,
        manual_links=[link.model_dump(mode="json")],
    )
    path = directory / "logbook.jsonl"
    lines = path.read_text().splitlines()
    lines[-1] = json.dumps(row)
    path.write_text("\n".join(lines) + "\n")
    view = read_logbook(directory)
    assert not view.problems
    assert len(view.by_type("attack_path")) == 1
    append(directory, {"type": "phase_started", "phase_id": "phase-8"})
    append(
        directory,
        {"type": "phase_closed", "phase_id": "phase-8", "verdict": "partial", "reason": "reviewed"},
    )
    detail = "\n".join(tool("phase_facts", item_id="8.8", page=p) for p in range(1, 8))
    assert old_id in detail
    assert ("legacy" if language == "en" else "heredado") in detail.lower()
    for item in ("8.8", "8.9", "9.10"):
        output = "\n".join(tool("phase_facts", item_id=item, page=p) for p in range(1, 8))
        for secret in ("alice@example.org", "192.0.2.3", "AKIAABCDEFGHIJKLMNOP"):  # gitleaks:allow
            assert secret not in output
    assert old_id not in tool("phase_facts", item_id="8.9")
    assert old_id not in tool("phase_facts", item_id="9.10")


@pytest.mark.parametrize("language", ["en", "es"])
def test_logbook_read_redacts_legacy_attack_path_prose(tmp_path, language):
    directory, tool, _ = supported_network(tmp_path, language)
    append(directory, {"type": "phase_started", "phase_id": "phase-8"})
    saved = append(
        directory,
        {
            "type": "attack_path",
            "text": "candidate",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    row = saved.model_dump(mode="json")
    row.pop("validation_version")
    secrets = ("192.0.2.3", "987654321098", "alice@example.org")
    row["text"] = "Legacy " + " ".join(secrets)
    row["reason"] = "Auditor review " + " ".join(secrets)
    path = directory / "logbook.jsonl"
    lines = path.read_text().splitlines()
    lines[-1] = json.dumps(row)
    path.write_text("\n".join(lines) + "\n")
    assert not read_logbook(directory).problems

    output = tool("logbook_read", seq=saved.seq)
    assert "Legacy" in output
    for secret in secrets:
        assert secret not in output
