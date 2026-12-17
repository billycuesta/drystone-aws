"""Return 2: completed-run boundaries and localized confirmation refusals."""

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import EvidenceEntry
from drystone.logbook.store import append, read_logbook
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.phases.progress import record_resolution
from tests.mcp.test_confirm import CONFIRMATION_PROTOCOLS, call_text
from tests.mcp.test_framework_relations import audit, load, reuse
from tests.mcp.test_reading import NOW, save_full_snapshot
from tests.project.test_project_store import make_project


def all_items_addressed(directory):
    for item in get_phase("phase-1").items:
        record_resolution(directory, "phase-1", item.id, "not_applicable", reason="Synthetic scope")


@pytest.mark.parametrize("decision", ["accept", "reject"])
def test_decided_finding_does_not_leak_into_next_items_only_run(tmp_path, decision):
    directory, server = audit(tmp_path, framework="None")
    all_items_addressed(directory)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    assert (
        read_logbook(directory).by_type("review_run_started")[-1].entry.items_only_complete_at_start
    )
    snapshot = save_full_snapshot(
        directory,
        make_project(),
        [
            EvidenceEntry(
                key="demo/items",
                region="global",
                status="collected",
                data={"synthetic": True},
                api_calls=("demo:ListItems",),
                collected_at=NOW,
            )
        ],
    )
    call_text(
        server,
        "review_finding_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Synthetic finding",
            "description": "Synthetic observation",
            "severity": "low",
            "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
        },
    )

    async def confirm(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    call_text(server, f"review_run_{decision}_all", {"phase_id": "phase-1"}, callback=confirm)
    assert "H-1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    resumed = build_server(directory.name, base=tmp_path)
    call_text(resumed, "automatic_phase_review", {"phase_id": "phase-1"})
    assert len(read_logbook(directory).by_type("review_run_started")) == 2
    assert "H-1" not in call_text(resumed, "review_run_summary", {"phase_id": "phase-1"})


def test_undecided_finding_carries_forward_and_decision_is_visible_in_current_run(tmp_path):
    directory, server = audit(tmp_path)
    load(tmp_path, server)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    snapshot = save_full_snapshot(
        directory,
        make_project(),
        [
            EvidenceEntry(
                key="demo/items",
                region="global",
                status="collected",
                data={"synthetic": True},
                api_calls=("demo:ListItems",),
                collected_at=NOW,
            )
        ],
    )
    call_text(
        server,
        "review_finding_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Synthetic pending",
            "description": "Synthetic observation",
            "severity": "low",
            "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
        },
    )
    # The reference was replaced independently while the run was unfinished.
    from tests.mcp.test_framework_relations_return1 import replace

    replace(tmp_path, server)
    assert "H-1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})

    async def confirm(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    call_text(server, "review_run_reject_all", {"phase_id": "phase-1"}, callback=confirm)
    assert "H-1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("mode", ["cancel", "decline", "required", "stale"])
@pytest.mark.parametrize("kind", ["item", "relation", "run"])
def test_spanish_confirmation_refusals_are_localized(tmp_path, mode, kind, protocol):
    directory, server = audit(tmp_path, language="es")
    load(tmp_path, server)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    call_text(
        server,
        "review_item_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "basis": "limitation",
            "reason": "Brecha sintética",
        },
    )
    item = read_logbook(directory).by_type("item_proposed")[-1].entry
    call_text(
        server,
        "review_relation_propose",
        {
            "phase_id": "phase-1",
            "requirement_id": "synthetic:1",
            "state": "not_determinable",
            "explanation": "No se puede determinar",
            "item_ids": ["1.1"],
        },
    )
    relation = read_logbook(directory).by_type("review_relation_proposed")[-1].entry
    tool, args = {
        "item": ("review_item_accept", {"proposal_id": item.id}),
        "relation": ("review_relation_accept", {"proposal_id": relation.id}),
        "run": ("review_run_accept_all", {"phase_id": "phase-1"}),
    }[kind]

    async def answer(ctx, params):
        if mode in {"cancel", "decline"}:
            return ElicitResult(action=mode)
        if kind == "relation":
            append(
                directory,
                {
                    "type": "review_relation_rejected",
                    "proposal_id": relation.id,
                    "run_id": relation.run_id,
                },
            )
        else:
            record_resolution(
                directory, "phase-1", "1.1", basis="limitation", reason="Respuesta del auditor"
            )
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    result = call_text(
        server, tool, args, callback=None if mode == "required" else answer, protocol=protocol
    )
    if mode == "cancel":
        assert "Cancelado por el auditor" in result
    elif mode == "decline":
        assert "Rechazado por el auditor" in result
    elif mode == "required":
        assert "requiere confirmación del auditor" in result
    else:
        assert "cambió" in result or "ya no" in result
    assert "requires auditor confirmation" not in result
    assert "Declined by the auditor" not in result
    assert "request the decision again" not in result
    if mode != "stale":
        assert not read_logbook(directory).by_type("review_relation_accepted")


def test_empty_items_only_run_completes_so_the_next_call_starts_a_fresh_run(tmp_path):
    directory, server = audit(tmp_path, framework="None")
    all_items_addressed(directory)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    assert len(read_logbook(directory).by_type("review_run_started")) == 2
