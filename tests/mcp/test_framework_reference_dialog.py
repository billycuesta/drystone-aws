"""Framework reference dialog: cancel, explicit opt-out, name mismatch, unavailable client.

Synthetic reference text only (ADR 0003); no framework wording is copied here.
"""

import json

import pytest
from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from tests.mcp.test_confirm import CONFIRMATION_PROTOCOLS, call_text
from tests.mcp.test_framework_reference import BASE, select
from tests.mcp.test_framework_relations import audit


async def cancel(ctx, params):
    return ElicitResult(action="cancel")


def synthetic_reference(tmp_path, framework):
    source = tmp_path / "synthetic.json"
    source.write_text(json.dumps({**BASE, "framework": framework}))
    return source


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_cancelled_reference_dialog_does_not_start_automatic_review(tmp_path, protocol):
    directory, server = audit(tmp_path)
    text = call_text(
        server,
        "automatic_phase_review",
        {"phase_id": "phase-1"},
        callback=cancel,
        protocol=protocol,
    )
    assert text == engine_text("review.reference_not_started", "en")
    assert not read_logbook(directory).by_type("review_run_started")
    assert not (directory / "framework_references" / "phase-1.json").exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("decision", ["accept", "decline"])
def test_name_mismatch_is_asked_and_decided_by_the_auditor(tmp_path, protocol, decision):
    directory, server = audit(tmp_path)
    source = synthetic_reference(tmp_path, "Other Framework")
    messages = []
    text = call_text(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        callback=select(source, messages=messages, mismatch=decision),
        protocol=protocol,
    )
    assert len(messages) == 2
    assert "without" in messages[0]
    assert "differs" in messages[1]
    reference_file = directory / "framework_references" / "phase-1.json"
    if decision == "accept":
        assert text.startswith(engine_text("framework.loaded", "en"))
        assert reference_file.exists()
    else:
        assert text == engine_text("framework.without", "en")
        assert not reference_file.exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_matching_reference_loads_after_accept(tmp_path, protocol):
    directory, server = audit(tmp_path)
    source = synthetic_reference(tmp_path, "PCI DSS")
    text = call_text(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        callback=select(source),
        protocol=protocol,
    )
    assert text.startswith(engine_text("framework.loaded", "en"))
    assert (directory / "framework_references" / "phase-1.json").exists()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("tool", ["framework_load", "automatic_phase_review"])
def test_client_that_cannot_show_the_dialog_gets_an_explanation(tmp_path, protocol, language, tool):
    directory, server = audit(tmp_path, language=language)
    text = call_text(server, tool, {"phase_id": "phase-1"}, protocol=protocol)
    assert text == engine_text("framework.confirmation_unavailable", language)
    assert text != "requires auditor confirmation"
    assert not read_logbook(directory).by_type("review_run_started")
    assert not (directory / "framework_references" / "phase-1.json").exists()
