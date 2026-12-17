"""Synthetic framework requirements at the MCP review and saved presentation seams."""

import json

import pytest
from mcp.types import ElicitResult

from drystone.core.evidence import EvidenceEntry
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.mcp.ui_state import build_ui_state
from drystone.phases.loader import get_phase
from drystone.phases.progress import record_resolution, start_phase
from drystone.project.store import create_project
from tests.mcp.test_confirm import call_text
from tests.mcp.test_framework_reference import BASE, select
from tests.mcp.test_reading import NOW, save_full_snapshot
from tests.project.test_project_store import make_project


async def confirm(ctx, params):
    return ElicitResult(action="accept", content={"decision": "Confirm"})


def audit(tmp_path, language="en", framework="PCI DSS v4.0.1"):
    project = make_project(framework=framework, language=language)
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    return directory, build_server(project.slug, base=tmp_path)


def load(tmp_path, server, *, requirements=None):
    source = tmp_path / "synthetic.json"
    document = {
        **BASE,
        "controls": requirements
        or [
            {"id": "synthetic:1", "text": "Synthetic frobnication required"},
            {"id": "synthetic:2", "text": "Synthetic unrelated process"},
        ],
    }
    source.write_text(json.dumps(document))
    assert call_text(server, "framework_load", {"phase_id": "phase-1"}, callback=select(source))


async def reuse(ctx, params):
    return ElicitResult(action="accept", content={"decision": "reuse"})


def test_review_start_loads_reference_in_same_dialog_and_keeps_text_untrusted(tmp_path):
    directory, server = audit(tmp_path)
    source = tmp_path / "reference.json"
    source.write_text(
        json.dumps(
            {
                **BASE,
                "controls": [
                    {"id": "synthetic:1", "text": "Synthetic frobnication required"},
                ],
            }
        )
    )
    procedure = call_text(
        server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=select(source)
    )
    assert "loaded" in procedure.lower() and "synthetic:1" in procedure
    assert "<drystone-untrusted" in procedure
    assert "Synthetic frobnication required" not in procedure
    assert read_logbook(directory).by_type("review_run_started")[-1].entry.source_hash
    assert len(read_logbook(directory).by_type("framework_reference_loaded")) == 1


def test_review_start_reuses_reference_and_cancellation_runs_items_only(tmp_path):
    directory, server = audit(tmp_path)
    load(tmp_path, server)
    procedure = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    assert "synthetic:1" in procedure and "framework reference" in procedure.lower()
    assert len(read_logbook(directory).by_type("review_run_started")) == 1
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    assert len(read_logbook(directory).by_type("review_run_started")) == 1

    for item in get_phase("phase-1").items:
        record_resolution(directory, "phase-1", item.id, "not_applicable", reason="Synthetic scope")
    call_text(
        server,
        "review_annex_record",
        {"phase_id": "phase-1", "requirement_ids": ["synthetic:1", "synthetic:2"]},
    )

    async def cancel(ctx, params):
        return ElicitResult(action="cancel")

    async def without(ctx, params):
        return ElicitResult(action="accept", content={"decision": "without"})

    # Cancelling the reference dialog starts nothing; only the explicit "without" does.
    refused = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=cancel)
    assert "not started" in refused.lower() and "Pending items" not in refused
    assert len(read_logbook(directory).by_type("review_run_started")) == 1
    answered = call_text(
        server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=without
    )
    assert "without" in answered.lower() and "Pending items" in answered
    none_dir, none_server = audit(tmp_path / "other", framework="None")
    response = call_text(none_server, "automatic_phase_review", {"phase_id": "phase-1"})
    assert "without" in response.lower() and "Pending items" in response
    assert not read_logbook(none_dir).by_type("framework_reference_loaded")


@pytest.mark.parametrize("language", ["en", "es"])
def test_relation_validation_annex_and_single_decisions(tmp_path, language):
    directory, server = audit(tmp_path, language=language)
    load(tmp_path, server)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    args = {
        "phase_id": "phase-1",
        "requirement_id": "synthetic:1",
        "state": "not_determinable",
        "explanation": "Synthetic AWS evidence does not establish approval",
        "item_ids": ["1.1"],
    }
    assert "synthetic:1" in call_text(server, "review_relation_propose", args)
    proposal = read_logbook(directory).by_type("review_relation_proposed")[0].entry
    assert (proposal.framework, proposal.version, proposal.requirement_id) == (
        "PCI DSS",
        "v4.0.1",
        "synthetic:1",
    )
    assert proposal.confirmed_by_auditor is False
    assert "synthetic:1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    required = (
        "requires auditor confirmation" if language == "en" else "requiere confirmación del auditor"
    )
    assert required in call_text(server, "review_relation_accept", {"proposal_id": proposal.id})
    assert "synthetic:1" in call_text(
        server, "review_relation_accept", {"proposal_id": proposal.id}, callback=confirm
    )
    assert (
        read_logbook(directory).by_type("review_relation_accepted")[-1].entry.proposal_id
        == proposal.id
    )
    assert (
        "unknown"
        in call_text(
            server, "review_relation_propose", {**args, "requirement_id": "synthetic:missing"}
        ).lower()
    )
    assert (
        "finding"
        in call_text(
            server,
            "review_relation_propose",
            {**args, "requirement_id": "synthetic:2", "state": "contradicted"},
        ).lower()
    )
    assert "synthetic:2" in call_text(
        server, "review_annex_record", {"phase_id": "phase-1", "requirement_ids": ["synthetic:2"]}
    )
    assert len(read_logbook(directory).by_type("review_annex")) == 1
    assert "synthetic:2" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert (
        "already"
        in call_text(
            server,
            "review_annex_record",
            {"phase_id": "phase-1", "requirement_ids": ["synthetic:2"]},
        ).lower()
    )
    assert len(read_logbook(directory).by_type("review_relation_proposed")) == 1


def test_rejected_relations_bulk_and_annex_are_bound_to_one_run(tmp_path):
    directory, server = audit(tmp_path)
    load(tmp_path, server)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    args = {
        "phase_id": "phase-1",
        "requirement_id": "synthetic:1",
        "state": "not_determinable",
        "explanation": "Synthetic evidence cannot determine this",
        "item_ids": ["1.1"],
    }
    call_text(server, "review_relation_propose", args)
    call_text(
        server, "review_annex_record", {"phase_id": "phase-1", "requirement_ids": ["synthetic:2"]}
    )
    assert "confirmation" in call_text(server, "review_run_reject_all", {"phase_id": "phase-1"})
    assert not read_logbook(directory).by_type("review_relation_rejected")
    call_text(server, "review_run_reject_all", {"phase_id": "phase-1"}, callback=confirm)
    assert len(read_logbook(directory).by_type("review_relation_rejected")) == 1
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    assert len(read_logbook(directory).by_type("review_run_started")) == 2
    assert "synthetic:2" not in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert "synthetic:2" in call_text(
        server,
        "review_annex_record",
        {"phase_id": "phase-1", "requirement_ids": ["synthetic:1", "synthetic:2"]},
    )


def test_discarded_finding_cannot_support_contradicted_relation(tmp_path):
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
            "title": "Synthetic finding",
            "description": "Synthetic observation",
            "severity": "low",
            "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
        },
    )
    call_text(server, "review_run_reject_all", {"phase_id": "phase-1"}, callback=confirm)
    assert read_logbook(directory).findings()["H-1"].discard is not None
    response = call_text(
        server,
        "review_relation_propose",
        {
            "phase_id": "phase-1",
            "requirement_id": "synthetic:1",
            "state": "contradicted",
            "explanation": "Synthetic observation",
            "finding_ids": ["H-1"],
        },
    )
    assert "finding" in response.lower()
    assert not read_logbook(directory).by_type("review_relation_proposed")


def test_supported_relation_needs_cited_collected_evidence(tmp_path):
    directory, server = audit(tmp_path)
    load(tmp_path, server)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    args = {
        "phase_id": "phase-1",
        "requirement_id": "synthetic:1",
        "state": "supported",
        "explanation": "Synthetic observation supports it",
        "item_ids": ["1.1"],
    }
    assert "evidence" in call_text(server, "review_relation_propose", args).lower()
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
    assert call_text(
        server,
        "review_item_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "basis": "evidence",
            "conclusion": "Synthetic observation",
            "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
        },
    )
    assert "synthetic:1" in call_text(server, "review_relation_propose", args)
    assert len(read_logbook(directory).by_type("review_relation_proposed")) == 1


def test_contradiction_requires_existing_finding_and_survives_reference_replacement(tmp_path):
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
    assert "H-1" in call_text(
        server,
        "review_finding_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Synthetic mismatch",
            "description": "Synthetic observation",
            "severity": "low",
            "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
        },
    )
    args = {
        "phase_id": "phase-1",
        "requirement_id": "synthetic:1",
        "state": "contradicted",
        "explanation": "Synthetic evidence contradicts requirement",
        "item_ids": ["1.1"],
        "finding_ids": ["H-1"],
    }
    assert "synthetic:1" in call_text(server, "review_relation_propose", args)
    proposal = read_logbook(directory).by_type("review_relation_proposed")[-1].entry
    assert proposal.finding_ids == ("H-1",)
    # Later reference edits cannot rewrite recorded framework/version or the decision.
    source = tmp_path / "changed.json"
    source.write_text(
        json.dumps(
            {
                **BASE,
                "version": "v9",
                "controls": [{"id": "synthetic:3", "text": "Synthetic changed"}],
            }
        )
    )
    # A reference cannot be replaced while the run is open: the auditor ends the run first.
    call_text(server, "review_run_end", {"phase_id": "phase-1"}, callback=confirm)
    assert call_text(
        server,
        "framework_load",
        {"phase_id": "phase-1"},
        callback=select(source, mismatch="accept"),
    )
    assert "synthetic:1" in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert "synthetic:1" in call_text(
        server, "review_relation_reject", {"proposal_id": proposal.id}, callback=confirm
    )
    assert (
        read_logbook(directory).by_type("review_relation_rejected")[-1].entry.proposal_id
        == proposal.id
    )
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    assert len(read_logbook(directory).by_type("review_run_started")) == 2
    assert "synthetic:1" not in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert "synthetic:3" in call_text(
        server, "review_annex_record", {"phase_id": "phase-1", "requirement_ids": ["synthetic:3"]}
    )


def test_ui_state_exposes_loaded_reference_per_phase(tmp_path):
    directory, server = audit(tmp_path)
    state = build_ui_state(directory)
    assert "framework_reference" not in state["phases"][0]
    load(tmp_path, server)
    state = build_ui_state(directory)
    assert state["phases"][0]["framework_reference"] == {
        "framework": "PCI DSS",
        "version": "v4.0.1",
    }
    assert "framework_reference" not in state["phases"][1]
