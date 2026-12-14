"""Findings block: accepted findings and confirmed judgements; the rest only on request."""

import pytest

from drystone.logbook.store import append
from drystone.project.store import create_project, project_dir
from drystone.report import ReportError, findings_block, parse_blocks, render_report
from drystone.report.render import ReportHeader
from tests.logbook.test_finding_lifecycle import acceptance, proposal
from tests.logbook.test_logbook import evidence
from tests.project.test_project_store import make_project

JUDGEMENT = {"origin": "auditor", "confirmed_by_auditor": True}


@pytest.fixture(params=["en", "es"])
def audit(request, tmp_path):
    project = make_project(language=request.param)
    directory = create_project(project, base=tmp_path)
    evidence(directory)
    return request.param, project.slug, directory, tmp_path


def texts(block):
    return [(i.title, i.severity, i.status) for i in block.items]


def accept(directory, title, severity="medium", item="1.1"):
    entry = append(directory, proposal(title=title, item_id=item, severity=severity))
    append(directory, acceptance(entry.finding_id, title=title, severity=severity, item_id=item))
    return entry.finding_id


def test_accepted_finding_appears_with_the_auditor_severity(audit):
    _, slug, directory, root = audit
    accept(directory, "Open admin role", severity="high")
    block = findings_block(slug, root, items=["1.1"])
    assert block.type == "findings"
    assert [(t, s) for t, s, _ in texts(block)] == [("Open admin role", "high")]


def test_severity_edited_by_the_auditor_wins(audit):
    _, slug, directory, root = audit
    finding_id = accept(directory, "Open admin role", severity="medium")
    append(directory, {"type": "finding_edited", "finding_id": finding_id, "severity": "critical"})
    block = findings_block(slug, root, items=["1.1"])
    assert block.items[0].severity == "critical"


def test_open_proposal_is_absent_by_default(audit):
    _, slug, directory, root = audit
    append(directory, proposal(title="Maybe a problem"))
    assert findings_block(slug, root, items=["1.1"]).items == ()


def test_open_proposal_is_marked_provisional_when_requested(audit):
    language, slug, directory, root = audit
    append(directory, proposal(title="Maybe a problem"))
    block = findings_block(slug, root, items=["1.1"], include_proposals=True)
    assert [i.title for i in block.items] == ["Maybe a problem"]
    expected = "provisional proposal" if language == "en" else "propuesta provisional"
    assert expected in block.items[0].status.lower()


def test_discarded_proposal_never_appears(audit):
    _, slug, directory, root = audit
    entry = append(directory, proposal(title="Dropped"))
    append(
        directory,
        {
            "type": "finding_discarded",
            "finding_id": entry.finding_id,
            "reason": "noise",
            "source_turn_id": "t1",
        },
    )
    assert findings_block(slug, root, items=["1.1"], include_proposals=True).items == ()


def test_only_the_requested_items_are_included(audit):
    _, slug, directory, root = audit
    accept(directory, "Here", item="1.1")
    assert findings_block(slug, root, items=["1.2"]).items == ()


def test_confirmed_hypothesis_is_a_judgement_and_open_one_is_not(audit):
    _, slug, directory, root = audit
    base = {
        "type": "hypothesis",
        "unconfirmed": "x",
        "confirm_by": "y",
        "finding_ids": [],
        "phase_id": "1",
        "item_id": "1.1",
        **JUDGEMENT,
    }
    append(directory, {**base, "statement": "Confirmed one", "status": "confirmed"})
    append(directory, {**base, "statement": "Open one"})
    block = findings_block(slug, root, items=["1.1"])
    assert [i.title for i in block.items] == ["Confirmed one"]
    both = findings_block(slug, root, items=["1.1"], include_unconfirmed=True)
    assert {i.title for i in both.items} == {"Confirmed one", "Open one"}


def test_leads_and_client_questions_only_on_request_and_marked(audit):
    language, slug, directory, root = audit
    append(directory, {"type": "lead", "text": "Check trust policy", **JUDGEMENT})
    append(
        directory,
        {
            "type": "client_request",
            "question": "Is the bucket public on purpose?",
            "why": "w",
            "priority": "high",
            "topic_block": "b",
            "origin_id": "o",
            "unblocks": "u",
            **JUDGEMENT,
        },
    )
    assert findings_block(slug, root, items=["1.1"]).items == ()
    block = findings_block(slug, root, items=["1.1"], include_unconfirmed=True)
    by_text = {i.title: i.status for i in block.items}
    assert set(by_text) >= {"Check trust policy", "Is the bucket public on purpose?"}
    lead = "lead" if language == "en" else "pista"
    question = "client question" if language == "en" else "pregunta al cliente"
    assert lead in by_text["Check trust policy"].lower()
    assert question in by_text["Is the bucket public on purpose?"].lower()


def test_block_renders_escaped_in_both_languages(audit):
    language, slug, directory, root = audit
    accept(directory, "<script>alert(1)</script>")
    block = findings_block(slug, root, items=["1.1"])
    parsed = parse_blocks([{"type": "title", "text": "1.1"}, block.model_dump()])
    header = ReportHeader("Acme", "2026-12-10", None, language)
    html = render_report(parsed, header)
    assert "<script>alert(1)" not in html
    assert "&lt;script&gt;" in html
    assert ("Accepted finding" if language == "en" else "Hallazgo aceptado") in html


def test_no_items_requested_is_an_error(audit):
    _, slug, _, root = audit
    with pytest.raises(ReportError):
        findings_block(slug, root, items=[])


def test_project_directory_helper_matches(audit):
    _, slug, directory, root = audit
    assert project_dir(slug, base=root) == directory


def mark_revalidate(directory, finding_id):
    append(
        directory,
        {
            "type": "finding_to_revalidate",
            "finding_id": finding_id,
            "snapshot": "one",
            "changes": ["iam/users changed"],
        },
    )


def revalidate(directory, finding_id):
    append(
        directory,
        {
            "type": "finding_revalidated",
            "finding_id": finding_id,
            "basis": "auditor_declaration",
            "statement": "Rechecked by the auditor.",
            "source_turn_id": "t2",
        },
    )


def test_finding_to_revalidate_is_marked_and_keeps_the_auditor_severity(audit):
    language, slug, directory, root = audit
    finding_id = accept(directory, "Open admin role", severity="high")
    mark_revalidate(directory, finding_id)
    item = findings_block(slug, root, items=["1.1"]).items[0]
    assert item.severity == "high"
    expected = "to revalidate" if language == "en" else "a revalidar"
    assert expected in item.status.lower()


def test_marker_disappears_after_revalidation(audit):
    language, slug, directory, root = audit
    finding_id = accept(directory, "Open admin role")
    mark_revalidate(directory, finding_id)
    revalidate(directory, finding_id)
    item = findings_block(slug, root, items=["1.1"]).items[0]
    assert "revalidar" not in item.status.lower()
    assert "revalidate" not in item.status.lower()


def test_ordinary_accepted_finding_has_no_marker(audit):
    _, slug, directory, root = audit
    accept(directory, "Open admin role")
    status = findings_block(slug, root, items=["1.1"]).items[0].status.lower()
    assert "revalidar" not in status and "revalidate" not in status
