"""Framework reference dialog when a review run was ended, skipped or still open (ticket 13)."""

import json

import pytest
from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp import framework
from drystone.mcp.i18n import engine_text
from tests.mcp.test_confirm import CONFIRMATION_PROTOCOLS, call_text
from tests.mcp.test_framework_reference import BASE, select
from tests.mcp.test_framework_relations import audit, confirm


def reference_file(tmp_path, name="reference.json"):
    source = tmp_path / name
    source.write_text(json.dumps({**BASE, "framework": "PCI DSS"}))
    return source


def started_runs(directory):
    return read_logbook(directory).by_type("review_run_started")


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("first", ["replace", "without"])
def test_dialog_is_offered_after_the_assistant_ends_the_open_run(tmp_path, protocol, first):
    directory, server = audit(tmp_path)
    source = reference_file(tmp_path)
    call_text(
        server,
        "automatic_phase_review",
        {"phase_id": "phase-1"},
        callback=select(source, decision=first),
        protocol=protocol,
    )
    call_text(
        server, "review_run_end", {"phase_id": "phase-1"}, callback=confirm, protocol=protocol
    )
    asked = []
    text = call_text(
        server,
        "automatic_phase_review",
        {"phase_id": "phase-1"},
        callback=select(source, decision="replace", messages=asked),
        protocol=protocol,
    )
    assert len(asked) == 1
    assert text.startswith(engine_text("framework.loaded", "en"))
    assert started_runs(directory)[-1].entry.source_hash is not None


def test_replace_with_tilde_path_loads_the_reference(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    directory, server = audit(tmp_path)
    reference_file(tmp_path, "home-reference.json")

    async def answer(ctx, params):
        if "differs" in params.message:
            return ElicitResult(action="accept", content={"decision": "accept"})
        return ElicitResult(
            action="accept", content={"decision": "replace", "path": "~/home-reference.json"}
        )

    text = call_text(server, "framework_load", {"phase_id": "phase-1"}, callback=answer)
    assert text.startswith(engine_text("framework.loaded", "en"))
    assert (directory / "framework_references" / "phase-1.json").exists()


def test_skipped_dialog_never_starts_a_run_as_without(tmp_path, monkeypatch):
    directory, server = audit(tmp_path)
    # The reference dialog is not offered (the choice resolver returns nothing).
    monkeypatch.setattr(framework, "review_run_open", lambda *args, **kwargs: True)
    text = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    assert text == engine_text("framework.not_offered", "en")
    assert not started_runs(directory)
    assert not (directory / "framework_references" / "phase-1.json").exists()


def test_open_run_says_so_explicitly_and_does_not_silently_drop_the_reference(tmp_path):
    directory, server = audit(tmp_path)
    source = reference_file(tmp_path)
    call_text(
        server,
        "automatic_phase_review",
        {"phase_id": "phase-1"},
        callback=select(source),
    )
    assert len(started_runs(directory)) == 1
    text = call_text(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        callback=select(source),
    )
    assert text == engine_text("framework.open_run_refused", "en")
    assert len(started_runs(directory)) == 1
