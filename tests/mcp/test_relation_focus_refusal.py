"""Relation focus refusals name the control, the evidence outside its focus and the focus."""

import pytest

from drystone.logbook.store import read_logbook
from tests.mcp.test_confirm import call_text
from tests.mcp.test_review_focus import (
    ACCOUNT_SUMMARY,
    NETWORK_ACLS,
    VPCS,
    audit,
    citation,
    control_document,
    load_document,
    propose_item,
    reuse,
    snapshot,
)

RELATION = {
    "phase_id": "phase-1",
    "state": "not_determinable",
    "explanation": "Synthetic AWS evidence does not establish approval",
    "item_ids": ["1.1"],
}


def focused_relations(tmp_path, *, language="en", control_focus=(NETWORK_ACLS,)):
    directory, server = audit(tmp_path, language=language)
    document = control_document(
        review_focus={"evidence": [ACCOUNT_SUMMARY, NETWORK_ACLS]},
        controls=[
            {
                "id": "synthetic:1",
                "text": "Synthetic frobnication required",
                "review_focus": {"evidence": list(control_focus)},
            },
            {"id": "synthetic:2", "text": "Synthetic unrelated process"},
        ],
    )
    assert "Invalid" not in load_document(tmp_path, server, document)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    return directory, server


@pytest.mark.parametrize(
    ("language", "phrases"),
    [
        (
            "en",
            ("not the whole review", "outside the review focus", "Review focus of this control"),
        ),
        ("es", ("no toda la revisión", "fuera del enfoque de revisión", "Enfoque de revisión")),
    ],
)
def test_refused_relation_names_control_offending_evidence_and_focus(tmp_path, language, phrases):
    directory, server = focused_relations(tmp_path, language=language)
    snap = snapshot(directory, ACCOUNT_SUMMARY)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])

    refusal = call_text(
        server, "review_relation_propose", {**RELATION, "requirement_id": "synthetic:1"}
    )

    assert "pci-dss:synthetic:1" in refusal
    assert ACCOUNT_SUMMARY in refusal
    assert NETWORK_ACLS in refusal
    assert all(phrase in refusal for phrase in phrases)
    assert "No se pudo continuar" not in refusal
    assert "could not proceed" not in refusal
    assert not read_logbook(directory).by_type("review_relation_proposed")


def test_refusal_of_one_relation_leaves_the_others_of_the_run_open(tmp_path):
    directory, server = focused_relations(tmp_path)
    snap = snapshot(directory, ACCOUNT_SUMMARY)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])
    refused = call_text(
        server, "review_relation_propose", {**RELATION, "requirement_id": "synthetic:1"}
    )
    assert "was refused" in refused

    accepted = call_text(
        server, "review_relation_propose", {**RELATION, "requirement_id": "synthetic:2"}
    )

    assert "synthetic:2" in accepted
    assert "refused" not in accepted
    recorded = read_logbook(directory).by_type("review_relation_proposed")
    assert [row.entry.requirement_id for row in recorded] == ["synthetic:2"]


def test_refusal_lists_every_offending_evidence_type_in_order(tmp_path):
    directory, server = focused_relations(tmp_path, control_focus=(VPCS,))
    snap = snapshot(directory, ACCOUNT_SUMMARY, NETWORK_ACLS)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY), citation(snap, NETWORK_ACLS)])

    refusal = call_text(
        server, "review_relation_propose", {**RELATION, "requirement_id": "synthetic:1"}
    )

    assert f"Evidence outside the focus: {NETWORK_ACLS}, {ACCOUNT_SUMMARY}." in refusal
    assert f"Review focus of this control: {VPCS}." in refusal
