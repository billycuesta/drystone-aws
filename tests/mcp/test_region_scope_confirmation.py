"""Item 1.3 at the catalog, phase review and scribe seams."""

from datetime import timedelta

import pytest
from pydantic import ValidationError

from drystone.cli.project_snapshot import record_scope_decision
from drystone.logbook.models import ItemProposed
from drystone.logbook.store import append, read_logbook
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.progress import summarize_phase
from drystone.project.store import create_project
from tests.mcp.test_confirm import call_text
from tests.mcp.test_data_store_inventory import EAST, WEST, regions
from tests.mcp.test_reading import NOW, entry, save_full_snapshot
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.mcp.test_whole_run_review import confirm
from tests.project.test_project_store import make_project

ITEM = {"phase_id": "phase-1", "item_id": "1.3"}
VPCS = "inventory/ec2_vpcs"
INSTANCES = "inventory/ec2_instances"
FUNCTIONS = "inventory/lambda_functions"
QUIET = "ap-south-1"


def setup_review(tmp_path, *, confirmed, language="en", inventory=()):
    project = make_project(language=language, regions=(EAST,), framework="none")
    directory = create_project(project, base=tmp_path)
    name = None
    if inventory:
        name = save_full_snapshot(
            directory, project, inventory, kind="inventory", started_at=NOW - timedelta(days=1)
        )
    if confirmed:
        project = record_scope_decision(project, (EAST, WEST), (EAST,), base=tmp_path)
    # A newer, unrelated scope decision must not be used for 1.3.
    append(
        directory,
        {
            "type": "scope_decision",
            "text": "Exclude the development team interviews.",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    save_full_snapshot(directory, project, (), inventory_snapshot=name)
    server = build_server(project.slug, base=tmp_path)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"})
    return directory, server


def propose_scope(server, reason=None, **extra):
    return call_text(
        server,
        "review_item_propose",
        {**ITEM, "basis": "auditor_declaration", "reason": reason, **extra},
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_recorded_region_scope_proposal_and_acceptance(tmp_path, language):
    directory, server = setup_review(tmp_path, confirmed=True, language=language)
    view = read_logbook(directory)
    decision = view.by_type("scope_decision")[0].entry

    facts = call_text(server, "phase_facts", {"item_id": "1.3"})
    assert EAST in facts and WEST not in facts
    assert decision.id in facts and "auditor_declaration" in facts
    assert "development team" not in facts
    script = call_text(server, "phase_start", {"phase_id": "phase-1"})
    if language == "es":
        assert "¿Qué regiones de AWS confirma el auditor" in script
        assert "Los recursos en una región no declarada" in script
        assert "Use la decisión de alcance registrada" in script
    else:
        assert "Which AWS regions does the auditor confirm" in script
        assert "Resources in an undeclared region" in script
        assert "Use the auditor's recorded region scope decision" in script

    for reason in (None, " ", "scope", view.by_type("scope_decision")[-1].entry.id):
        propose_scope(server, reason)
        assert not read_logbook(directory).by_type("item_proposed")

    reason = f"Region scope decision {decision.id}"
    propose_scope(server, reason)
    view = read_logbook(directory)
    (row,) = view.by_type("item_proposed")
    proposal = row.entry
    assert proposal.basis == "auditor_declaration"
    assert proposal.reason == reason and EAST in proposal.conclusion and not proposal.citations
    assert "1.3" in summarize_phase("phase-1", view, directory).required_open
    call_text(server, "review_item_accept", {"proposal_id": proposal.id}, callback=confirm)
    view = read_logbook(directory)
    review = next(row.entry for row in view.by_type("item_reviewed") if row.entry.item_id == "1.3")
    assert (review.basis, review.resolution) == ("auditor_declaration", "reviewed")
    assert review.conclusion == proposal.conclusion and review.reason == reason
    assert "1.3" not in summarize_phase("phase-1", view, directory).required_open


def test_region_scope_not_inferred_without_dialog_decision(tmp_path):
    directory, server = setup_review(tmp_path, confirmed=False)
    facts = call_text(server, "phase_facts", {"topic": "regions"})
    assert "Ask the auditor to confirm" in facts
    assert "Coverage gaps" not in facts
    propose_scope(server, "The project file lists a region")
    view = read_logbook(directory)
    assert not view.by_type("item_proposed")
    assert "1.3" in summarize_phase("phase-1", view, directory).required_open


def test_outside_region_scope_counts_are_positive_aggregate_and_nonblocking(tmp_path):
    directory, server = setup_review(
        tmp_path,
        confirmed=True,
        inventory=(
            regions(EAST, WEST, QUIET),
            entry(INSTANCES, EAST, {"count": 100}),
            entry(INSTANCES, WEST, {"count": 2}),
            entry(FUNCTIONS, WEST, {"count": 3}),
            entry(VPCS, WEST, {"count": 1, "resources": [{"IsDefault": True}]}),
            entry(VPCS, QUIET, None, "access_denied"),
        ),
    )
    read = call_text(server, "phase_facts", {"item_id": "1.3"})
    assert f"{WEST}: 5 observed non-default resources outside scope" in read
    assert "Possible finding in 1.3" in read and "does not block" in read
    assert "auditor_declaration" in read
    for omitted in (INSTANCES, FUNCTIONS, VPCS, QUIET, "access_denied", "Coverage gaps"):
        assert omitted not in read
    decision = read_logbook(directory).by_type("scope_decision")[0].entry
    propose_scope(server, f"Region scope decision {decision.id}")
    proposal = read_logbook(directory).by_type("item_proposed")[0].entry
    call_text(server, "review_item_accept", {"proposal_id": proposal.id}, callback=confirm)
    view = read_logbook(directory)
    assert "1.3" not in summarize_phase("phase-1", view, directory).required_open


def test_closing_region_scope_is_recorded_as_a_statement_even_if_misclassified(tmp_path):
    directory, server = setup_review(tmp_path, confirmed=True)
    call_text(server, "phase_start", {"phase_id": "phase-1"})
    _archive(directory, text="Close 1.3 on the confirmed regions.")
    extract_pending(
        directory,
        _backend({"kind": "item_addressed", **ITEM, "basis": "limitation", "reason": "Not read"}),
    )
    view = read_logbook(directory)
    review = next(row.entry for row in view.by_type("item_reviewed") if row.entry.item_id == "1.3")
    assert (review.resolution, review.basis, review.reason) == (
        "reviewed",
        "auditor_declaration",
        None,
    )
    assert EAST in review.conclusion


def test_region_scope_proposal_model_keeps_legacy_values_and_requires_reason():
    fields = {**ITEM, "type": "item_proposed", "id": "a" * 32, "seq": 1, "ts": NOW}
    for basis in ("limitation", "not_applicable", "evidence"):
        proposal = ItemProposed(**fields, basis=basis, reason="Reason", conclusion="Conclusion")
        assert ItemProposed.model_validate_json(proposal.model_dump_json()) == proposal
    for basis in ("limitation", "not_applicable", "evidence", "auditor_declaration"):
        with pytest.raises(ValidationError):
            ItemProposed(**fields, basis=basis)
    proposal = ItemProposed(**fields, basis="auditor_declaration", reason="Region scope decision")
    assert ItemProposed.model_validate_json(proposal.model_dump_json()) == proposal
