import io
import json
from datetime import timedelta
from itertools import count

import pytest

from drystone.ai.backends import AIError
from drystone.ai.config import AIConfig, save_config
from drystone.ai.safety import untrusted_block
from drystone.logbook.store import append, read_logbook
from drystone.mcp.findings import list_proposed, propose_finding
from drystone.mcp.scribe import extract as scribe
from drystone.mcp.scribe.archive import stop
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.phases.progress import record_resolution, start_phase, summarize_phase
from drystone.project.revalidation import apply_new_snapshot
from drystone.project.store import create_project, save_language
from tests.facts.test_tables import entry
from tests.mcp import test_reading
from tests.mcp.test_confirm import authorize, call_text
from tests.mcp.test_reading import call_tool, save_full_snapshot, unalias
from tests.project.test_project_store import make_project

_TURN = "8e250558-c3e4-4a45-8fb1-ab1805cd1a45"
_SECRET = "AKIAIOSFODNN7EXAMPLE"
_EVIDENCE = [{"path": "inputs/audit.txt"}]
_POINT = {"phase_id": "phase-1", "item_id": "1.1"}


class FakeBackend:
    def __init__(self, reply, *, error=None):
        self.reply = reply
        self.error = error
        self.calls = []

    def complete(self, prompt, *, system=None, timeout=120):
        self.calls.append((prompt, system, timeout))
        if self.error:
            raise self.error
        return self.reply(prompt) if callable(self.reply) else self.reply


def _archive(
    project,
    *,
    turn=_TURN,
    text="Auditor: reviewed the evidence",
    result=None,
    result_tool="mcp__drystone__read_evidence",
    assistant=None,
    runner=lambda _: None,
):
    transcript = project / "fixture.jsonl"
    rows = [{"type": "user", "uuid": turn, "message": {"role": "user", "content": text}}]
    if result is not None:
        for role, block in (
            (
                "assistant",
                {"type": "tool_use", "id": "call", "name": result_tool},
            ),
            ("user", {"type": "tool_result", "tool_use_id": "call", "content": result}),
        ):
            rows.append({"type": role, "message": {"role": role, "content": [block]}})
    if assistant is not None:
        rows.append({"type": "assistant", "message": {"role": "assistant", "content": assistant}})
    transcript.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    payload = {
        "session_id": "test-session",
        "transcript_path": str(transcript),
        "hook_event_name": "Stop",
    }
    assert stop(project, io.StringIO(json.dumps(payload)), runner=runner) == 0


def _backend(*annotations):
    return FakeBackend(json.dumps({"annotations": annotations}))


def _state(project):
    return [
        json.loads(line)
        for line in (project / "mcp" / "scribe_state.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]


@pytest.fixture
def audit(tmp_path):
    project = create_project(make_project(active_phase="phase-1"), base=tmp_path)
    start_phase(project, "phase-1")
    (project / "inputs").mkdir()
    (project / "inputs" / "audit.txt").write_text("Synthetic evidence", encoding="utf-8")
    return project


def _trusted_context(prompt):
    trusted, separator, turn = prompt.partition("\n\n<drystone-untrusted ")
    assert separator and turn.endswith(">")
    heading, context = trusted.split("\n", 1)
    assert heading == "Trusted project context (JSON):"
    return json.loads(context)


def test_project_context_supplies_current_review_target_end_to_end(audit):
    record_resolution(audit, "phase-1", "1.1", "not_applicable", reason="Initially out of scope")
    review = record_resolution(
        audit, "phase-1", "1.1", "reviewed", conclusion="Scope checked", citations=_EVIDENCE
    )
    snapshot = "123456789012-20260729T101112000000Z"
    append(audit, {"type": "snapshot_collected", "snapshot": snapshot})
    proposal_id = propose_finding(
        audit,
        **_POINT,
        title=f"Possible gap {_SECRET}",
        description="Review required",
        severity="medium",
    )
    note = append(
        audit,
        {"type": "note", "text": "Related note", "origin": "auditor", "confirmed_by_auditor": True},
    )
    _archive(audit, text="Please reopen the first item.")

    def reply(prompt):
        context = _trusted_context(prompt)
        target_id = context["active_phase"]["items"][0]["review_entry_id"]
        return json.dumps(
            {
                "annotations": [
                    {
                        "kind": "item_reopened",
                        "target_id": target_id,
                        "reason": "Auditor asked to reopen",
                    }
                ]
            }
        )

    backend = FakeBackend(reply)
    extract_pending(audit, backend)
    ((prompt, _, _),) = backend.calls
    context = _trusted_context(prompt)
    phase = get_phase("phase-1")
    assert context["active_phase"]["id"] == phase.id
    assert context["active_phase"]["title"] == phase.title
    items = context["active_phase"]["items"]
    assert [(item["id"], item["title"], item["required"]) for item in items] == [
        (item.id, item.title, item.required) for item in phase.items
    ]
    assert (items[0]["state"], items[0]["review_entry_id"]) == ("reviewed", review.id)
    assert (items[1]["state"], items[1]["review_entry_id"]) == ("pending", None)
    assert context["current_snapshot"] == snapshot
    assert context["pending_proposed_findings"] == [
        {"id": proposal_id, "title": "Possible gap [REDACTED]"}
    ]
    assert context["recent_notes"] == [{"id": note.id, "text": "Related note"}]
    assert _SECRET not in prompt and snapshot in prompt
    assert "Please reopen the first item." not in prompt.split("<drystone-untrusted", 1)[0]

    view = read_logbook(audit)
    (amendment,) = [entry for entry in view.entries if entry.type == "amendment"]
    assert (amendment.target_id, amendment.retracted) == (review.id, True)
    assert view.by_id(review.id).retracted
    assert _state(audit)[-1]["entry_ids"] == [amendment.id]


def test_discard_and_undo_by_word_control_acceptance_and_closure(audit):
    finding_id = propose_finding(
        audit,
        **_POINT,
        title="Observation",
        description="Details",
        severity="low",
        citations=_EVIDENCE,
    )
    for item in get_phase("phase-1").items:
        record_resolution(audit, "phase-1", item.id, "not_applicable", reason="Fixture")
    before = read_logbook(audit).entries
    _archive(audit, text=f"Discard {finding_id}: duplicate.")
    extract_pending(
        audit,
        _backend({"kind": "finding_discard", "finding_id": finding_id, "reason": "Duplicate"}),
    )
    *original, discard = read_logbook(audit).entries
    assert (discard.type, discard.finding_id, discard.reason) == (
        "finding_discarded",
        finding_id,
        "Duplicate",
    )
    assert tuple(original) == before
    assert not list_proposed(audit)
    server = build_server(audit.name, base=audit.parent)

    async def unexpected(ctx, params):
        pytest.fail(f"Unexpected elicitation: {params.message}")

    assert "discarded" in call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=unexpected
    )
    assert (
        "closed"
        in call_text(server, "phase_close", {"phase_id": "phase-1"}, callback=unexpected).lower()
    )
    _archive(
        audit,
        turn="1f9e504e-f79d-42bd-b614-4e23ca6b9bf9",
        text=f"Undo the discard of {finding_id}: it was distinct.",
    )
    backend = _backend(
        {"kind": "finding_undo_discard", "finding_id": finding_id, "reason": "Distinct observation"}
    )
    extract_pending(audit, backend)
    context = _trusted_context(backend.calls[0][0])
    assert context["discarded_findings"] == [{"id": finding_id, "title": "Observation"}]
    undo = read_logbook(audit).entries[-1]
    assert (undo.type, undo.finding_id, undo.reason) == (
        "finding_discard_undone",
        finding_id,
        "Distinct observation",
    )
    assert [proposal.finding_id for proposal in list_proposed(audit)] == [finding_id]


def test_no_active_phase_is_explicit_and_notes_still_extract(tmp_path):
    project = create_project(make_project(), base=tmp_path)
    _archive(project)
    backend = _backend({"kind": "note", "text": "An audit note"})
    extract_pending(project, backend)
    ((prompt, _, _),) = backend.calls
    context = _trusted_context(prompt)
    assert context["active_phase"] is None
    assert context["current_snapshot"] is None
    assert context["pending_proposed_findings"] == []
    (note,) = read_logbook(project).by_type("note")
    assert note.entry.text == "An audit note"


def test_maps_each_annotation_and_links_it_to_the_turn(audit):
    old_item = record_resolution(
        audit, "phase-1", "1.2", "reviewed", conclusion="Old item", citations=_EVIDENCE
    )
    old_note = append(
        audit,
        {"type": "note", "text": "Old note", "origin": "auditor", "confirmed_by_auditor": True},
    )
    backend = _backend(
        {"kind": "note", "text": "General note"},
        {"kind": "fact", "text": "Cited observation", "citations": _EVIDENCE},
        {"kind": "inference", "text": "Inferred observation", "citations": _EVIDENCE},
        {"kind": "auditor_declaration", "text": "Auditor declared this"},
        {"kind": "evidence_limitation", "text": "Scope was limited"},
        {"kind": "item_addressed", **_POINT, "conclusion": "Item checked", "citations": _EVIDENCE},
        {"kind": "item_reopened", "target_id": old_item.id, "reason": "Auditor asked to reopen"},
        {
            "kind": "proposed_finding",
            **_POINT,
            "title": "Check controls",
            "description": "Possible gap",
            "severity": "medium",
            "citations": _EVIDENCE,
        },
        {
            "kind": "amendment",
            "target_id": old_note.id,
            "reason": "Correction requested",
            "changes": {"text": "Corrected note"},
        },
    )
    _archive(audit, runner=lambda project: extract_pending(project, backend))

    view = read_logbook(audit)
    notes = [row.entry for row in view.by_type("note") if row.entry.id != old_note.id]
    assert [(row.text, row.basis, row.turn_id) for row in notes] == [
        ("General note", "pending_verification", _TURN),
        ("Cited observation", "verified", _TURN),
        ("Inferred observation", "inferred", _TURN),
        ("Auditor declared this", "auditor_declaration", _TURN),
        ("Scope was limited", "pending_verification", _TURN),
    ]
    assert [citation.model_dump() for citation in notes[1].citations] == _EVIDENCE
    addressed = view.by_type("item_reviewed")[-1].entry
    assert (addressed.item_id, addressed.resolution, addressed.origin) == (
        "1.1",
        "reviewed",
        "agent_proposed",
    )
    phase = summarize_phase("phase-1", view, audit)
    assert "1.1" not in phase.required_open and "1.2" in phase.required_open
    assert view.by_id(old_item.id).retracted
    assert view.by_id(old_note.id).entry.text == "Corrected note"
    assert not view.by_type("finding")
    (stored,) = view.by_type("proposed_finding")
    proposal = stored.entry
    assert (proposal.finding_id, proposal.title, proposal.source_turn_id) == (
        "H-1",
        "Check controls",
        _TURN,
    )
    assert not (audit / "mcp" / "proposed_findings.jsonl").exists()
    written = _state(audit)[-1]
    assert (written["turn_id"], written["status"], written["skipped"]) == (_TURN, "annotated", 0)
    assert written["entry_ids"] == [
        *(row.id for row in notes),
        addressed.id,
        view.entries[-3].id,
        proposal.id,
        view.entries[-1].id,
    ]
    assert len(written["summaries"]) == 9


@pytest.mark.parametrize(
    ("basis", "details", "text"),
    [
        ("evidence", {"conclusion": "Confirmed", "citations": _EVIDENCE}, "Confirmed"),
        ("auditor_declaration", {"conclusion": "Client confirmed"}, "Client confirmed"),
        ("not_applicable", {"reason": "Outside scope"}, "Outside scope"),
        ("limitation", {"reason": "No access"}, "No access"),
    ],
)
def test_stop_hook_records_and_reopens_item_on_each_basis(audit, basis, details, text):
    url = "https://example.com/docs"
    backend = _backend(
        {"kind": "item_addressed", **_POINT, "basis": basis, **details},
        {"kind": "note", "basis": "external_reference", "text": "Documentation", "url": url},
    )
    _archive(audit, text=text, runner=lambda project: extract_pending(project, backend))
    view = read_logbook(audit)
    (review,) = view.by_type("item_reviewed")
    (note,) = view.by_type("note")
    assert (review.entry.basis, review.entry.conclusion or review.entry.reason) == (basis, text)
    assert (note.entry.basis, note.entry.url) == ("external_reference", url)
    assert "1.1" not in summarize_phase("phase-1", view, audit).required_open
    assert _state(audit)[-1]["skipped"] == 0

    def reply(prompt):
        item = _trusted_context(prompt)["active_phase"]["items"][0]
        assert item["basis"] == basis
        return _backend(
            {"kind": "item_reopened", "target_id": item["review_entry_id"], "reason": "Undo"}
        ).reply

    backend = FakeBackend(reply)
    _archive(audit, turn="undo-turn", text="Undo", runner=lambda p: extract_pending(p, backend))
    updated = read_logbook(audit)
    assert updated.entries[:-1] == view.entries
    amendment = updated.entries[-1]
    assert (amendment.type, amendment.target_id, amendment.retracted) == (
        "amendment",
        review.entry.id,
        True,
    )
    assert "1.1" in summarize_phase("phase-1", updated, audit).required_open
    assert _state(audit)[-1]["skipped"] == 0


@pytest.mark.parametrize(
    ("annotation", "message"),
    [
        (
            {"basis": "evidence", "conclusion": "Checked"},
            "reviewed item requires collected evidence",
        ),
        (
            {
                "basis": "evidence",
                "conclusion": "Checked",
                "citations": [{"path": "inputs/no.txt"}],
            },
            "invalid citation",
        ),
        (
            {
                "basis": "evidence",
                "conclusion": "Checked",
                "citations": [{"path": "references/doc"}],
            },
            "reviewed item requires collected evidence",
        ),
        ({"basis": "auditor_declaration"}, "auditor declaration requires a statement"),
        ({"basis": "not_applicable", "reason": " "}, "item treatment requires a reason"),
        ({"basis": "limitation"}, "item treatment requires a reason"),
        (
            {"kind": "note", "basis": "external_reference", "text": "Documentation"},
            "external reference requires an HTTP or HTTPS URL",
        ),
        (
            {
                "kind": "note",
                "basis": "external_reference",
                "text": "Documentation",
                "url": "file:///tmp/doc",
            },
            "external reference requires an HTTP or HTTPS URL",
        ),
        (
            {
                "kind": "note",
                "basis": "external_reference",
                "text": "Documentation",
                "url": f"https://example.com/docs?q={_SECRET}",
            },
            "unsafe annotation data",
        ),
    ],
)
def test_stop_hook_rejects_invalid_treatment_or_external_reference(audit, annotation, message):
    (audit / "references").mkdir()
    (audit / "references" / "doc").write_text("Documentation")
    backend = _backend({"kind": "item_addressed", **_POINT, **annotation})
    before = read_logbook(audit).entries
    _archive(audit, runner=lambda project: extract_pending(project, backend))
    assert read_logbook(audit).entries == before
    assert _state(audit)[-1]["skipped"] == 1
    assert scribe.last_annotated_summaries(audit) == ()
    (notice,) = _state(audit)[-1]["rejections"]
    assert notice.endswith(message)


def test_accepts_unread_current_evidence_but_rejects_invented_citations(audit):
    project = make_project(active_phase="phase-1")
    key, region = "iam/roles", "global"
    name = save_full_snapshot(audit, project, [entry(key, region, [])])
    source = {"snapshot": name, "key": key, "region": region}
    _archive(audit)
    backend = _backend(
        {"kind": "fact", "text": "Not read in this session", "citations": [source]},
        {"kind": "fact", "text": "Invented", "citations": [{**source, "key": "iam/missing"}]},
    )

    extract_pending(audit, backend)

    (note,) = read_logbook(audit).by_type("note")
    assert (note.entry.text, note.entry.basis) == ("Not read in this session", "verified")
    assert [citation.model_dump() for citation in note.entry.citations] == [source]
    ((prompt, system, _),) = backend.calls
    assert [unalias(x) for x in _trusted_context(prompt)["allowed_snapshot_citations"]] == [
        f"[[evidence:{name}/{key}@{region}]]"
    ]
    assert project.account_id in prompt
    assert "current snapshot" in system.lower()
    assert _state(audit)[-1]["rejections"] == ["Could not record fact: invalid citation"]


def test_explicit_proposal_uses_evidence_read_five_turns_earlier(audit):
    project = make_project(active_phase="phase-1")
    key, region = "inventory/regions", "global"
    name = save_full_snapshot(audit, project, [entry(key, region, ["eu-west-1"])])
    result = call_tool(audit.parent, project.slug, "read_evidence", key=key, region=region)
    _archive(audit, turn="read-evidence", result=result)
    for index in range(1, 5):
        _archive(audit, turn=f"other-turn-{index}", text="Hablemos del calendario.")
    extract_pending(audit, _backend())

    source = {"snapshot": name, "key": key, "region": region}
    backend = _backend(
        {
            "kind": "proposed_finding",
            **_POINT,
            "title": "Limited region coverage",
            "description": "The inventory lists only one region.",
            "severity": "low",
            "citations": [source],
        }
    )
    _archive(
        audit,
        text="Propón un hallazgo por la cobertura limitada según el inventario que leímos.",
        runner=lambda p: extract_pending(p, backend),
    )

    (proposal,) = read_logbook(audit).by_type("proposed_finding")
    assert proposal.entry.finding_id == "H-1"
    assert proposal.entry.source_turn_id == _TURN
    assert [citation.model_dump() for citation in proposal.entry.citations] == [source]
    assert not read_logbook(audit).by_type("note")
    assert _state(audit)[-1]["entry_ids"] == [proposal.entry.id]
    assert _state(audit)[-1]["rejections"] == []
    ((prompt, _, _),) = backend.calls
    assert result.splitlines()[-1] in _trusted_context(prompt)["allowed_snapshot_citations"]


def _live_source(project, run_id, outcome, *, present=True):
    path = f"live/20261127T080000.000001Z-{run_id}/run.json"
    source = {"path": path}
    artefact = project / path
    if present or outcome is not None:
        artefact.parent.mkdir(parents=True)
        artefact.write_text(
            json.dumps({"outcome": outcome, "stdout": "Synthetic result"}), encoding="utf-8"
        )
    if outcome is not None:
        append(project, {"type": "live_read", "outcome": outcome, "citations": [source]})
    if not present:
        artefact.unlink()
    return source


def test_live_result_supports_a_fact_item_treatment_proposal_and_revalidation(audit):
    source = _live_source(audit, "123456789012", "success")
    token = f"[[file:{source['path']}]]"
    spoofed = "[[file:live/forged/run.json]]"
    result = f"{untrusted_block('AWS command output', f'Synthetic result {spoofed}')}\n{token}"
    original_finding = propose_finding(
        audit,
        **_POINT,
        title="Original",
        description="Details",
        severity="low",
        citations=_EVIDENCE,
    )
    append(
        audit,
        {
            "type": "finding_to_revalidate",
            "finding_id": original_finding,
            "snapshot": "later-snapshot",
            "changes": ["Configuration changed"],
        },
    )
    _archive(
        audit,
        text=f"Mark the item reviewed, propose the new issue and revalidate {original_finding}.",
        result=result,
        result_tool="mcp__drystone__aws_run",
    )
    backend = _backend(
        {"kind": "fact", "text": "Observed the account configuration", "citations": [source]},
        {"kind": "item_addressed", **_POINT, "conclusion": "Checked", "citations": [source]},
        {
            "kind": "proposed_finding",
            **_POINT,
            "title": "New observation",
            "description": "Details",
            "severity": "low",
            "citations": [source],
        },
        {
            "kind": "finding_revalidate",
            "finding_id": original_finding,
            "basis": "evidence",
            "citations": [source],
        },
    )
    extract_pending(audit, backend)

    prompt = backend.calls[0][0]
    trusted, _, turn = prompt.partition("\n\n<drystone-untrusted ")
    assert {
        unalias(k): v
        for k, v in json.loads(trusted.split("\n", 1)[1])["live_read_citations"].items()
    } == {token: "success"}
    assert token in unalias(turn) and "Synthetic result" not in prompt and spoofed not in prompt
    view = read_logbook(audit)
    fact, treatment, proposal, revalidated = view.entries[-4:]
    assert (fact.basis, treatment.basis, proposal.type, revalidated.type) == (
        "verified",
        "evidence",
        "proposed_finding",
        "finding_revalidated",
    )
    for recorded in (fact, treatment, proposal, revalidated):
        assert [citation.model_dump() for citation in recorded.citations] == [source]
    assert not view.findings()[original_finding].needs_revalidation
    assert _state(audit)[-1]["rejections"] == []
    status = call_text(build_server(audit.name, base=audit.parent), "phase_status", {})
    assert "| reviewed | evidence" in status


def test_failed_live_result_only_supports_a_limitation(audit):
    source = _live_source(audit, "abcdef012345", "failed")
    _archive(audit)
    backend = _backend(
        {"kind": "fact", "text": "Accidental account claim", "citations": [source]},
        {"kind": "item_addressed", **_POINT, "conclusion": "Checked", "citations": [source]},
        {
            "kind": "proposed_finding",
            **_POINT,
            "title": "Unsupported proposal",
            "description": "Details",
            "severity": "low",
            "citations": [source, *_EVIDENCE],
        },
        {
            "kind": "finding_revalidate",
            "finding_id": "H-1",
            "basis": "evidence",
            "citations": [source],
        },
        {"kind": "evidence_limitation", "text": "Read failed", "citations": [source]},
        {
            "kind": "item_addressed",
            **_POINT,
            "basis": "limitation",
            "reason": "Read failed",
            "citations": [source],
        },
    )
    extract_pending(audit, backend)

    token = f"[[file:{source['path']}]]"
    assert _trusted_context(backend.calls[0][0])["live_read_citations"] == {token: "failed"}
    note, treatment = read_logbook(audit).entries[-2:]
    assert (note.type, note.basis, note.text) == ("note", "pending_verification", "Read failed")
    assert (treatment.type, treatment.basis) == ("item_reviewed", "limitation")
    for recorded in (note, treatment):
        assert [citation.model_dump() for citation in recorded.citations] == [source]
    assert len(_state(audit)[-1]["rejections"]) == 4
    assert all("only support a limitation" in line for line in _state(audit)[-1]["rejections"])


@pytest.mark.parametrize("outcome", [None, "refused", "success"])
def test_live_citation_requires_a_logged_read_with_an_existing_artefact(audit, outcome):
    source = _live_source(audit, "abcdef012345", outcome, present=outcome != "success")
    before = read_logbook(audit).entries
    _archive(audit, assistant=f"I read {source['path']}.")
    extract_pending(audit, _backend({"kind": "fact", "text": "Unsupported", "citations": [source]}))

    assert read_logbook(audit).entries == before
    assert _state(audit)[-1]["rejections"] == ["Could not record fact: invalid citation"]


@pytest.mark.parametrize("accepted", [False, True])
@pytest.mark.parametrize("basis", ["evidence", "auditor_declaration"])
def test_stop_hook_revalidates_only_on_current_basis(audit, accepted, basis, monkeypatch):
    project = make_project(active_phase="phase-1")
    key, region = "inventory/regions", "global"
    clock = test_reading.NOW
    ticks = count()

    def collect(data):
        timestamp = clock + timedelta(seconds=next(ticks))
        monkeypatch.setattr(test_reading, "NOW", timestamp)
        row = entry(key, region, data).model_copy(update={"collected_at": timestamp})
        save_full_snapshot(audit, project, [row])
        result = call_tool(audit.parent, project.slug, "read_evidence", key=key, region=region)
        name = result.splitlines()[-1].removeprefix("[[evidence:").partition("/")[0]
        return result, {"snapshot": name, "key": key, "region": region}

    old_result, old = collect(["original"])
    finding_id = propose_finding(
        audit,
        **_POINT,
        title="Observation",
        description="Details",
        severity="low",
        citations=[old],
    )
    if accepted:

        async def accept(ctx, params):
            return authorize(params.message)

        server = build_server(audit.name, base=audit.parent)
        assert call_text(server, "finding_accept", {"finding_id": finding_id}, callback=accept) == (
            f"{finding_id} accepted"
        )
    result, current = collect(["changed"])
    assert apply_new_snapshot(audit).marked_findings == (finding_id,)
    before = read_logbook(audit)
    annotation = {"kind": "finding_revalidate", "finding_id": finding_id, "basis": basis}
    _archive(
        audit,
        text=f"Revalidate {finding_id}.",
        runner=lambda p: extract_pending(p, _backend(annotation)),
    )
    assert read_logbook(audit) == before
    assert _state(audit)[-1]["skipped"] == 1
    if basis == "evidence":
        _archive(
            audit,
            turn="old-basis",
            text=f"Revalidate {finding_id} with old evidence.",
            result=old_result,
            runner=lambda p: extract_pending(p, _backend({**annotation, "citations": [old]})),
        )
        assert read_logbook(audit) == before
        assert _state(audit)[-1]["skipped"] == 1
        valid = {**annotation, "citations": [current]}
    else:
        valid = {**annotation, "statement": "I checked the current configuration"}
    backend = _backend(valid)
    _archive(
        audit,
        turn="new-basis",
        text=f"Revalidate {finding_id} with my current basis.",
        result=result,
        runner=lambda p: extract_pending(p, backend),
    )
    assert _trusted_context(backend.calls[0][0])["findings_to_revalidate"][0]["id"] == finding_id
    after = read_logbook(audit)
    assert after.entries[:-1] == before.entries
    revalidated = after.entries[-1]
    assert (revalidated.type, revalidated.finding_id, revalidated.basis) == (
        "finding_revalidated",
        finding_id,
        basis,
    )
    assert (revalidated.statement or [c.model_dump() for c in revalidated.citations]) == (
        valid.get("statement") or [{**current, "snapshot": unalias(current["snapshot"])}]
    )
    assert not after.findings()[finding_id].needs_revalidation
    collect(["changed again"])
    assert apply_new_snapshot(audit).marked_findings == (
        (finding_id,) if basis == "evidence" else ()
    )


@pytest.mark.parametrize("newest", [True, False], ids=["latest-token", "stale-token"])
def test_revalidates_proposed_h2_with_the_latest_credential_report_token(
    audit, monkeypatch, newest
):
    project = make_project(active_phase="phase-1")
    key, region = "iam/credential_report", "global"
    scope = {"phase_id": "phase-1", "item_id": "1.9"}
    old = save_full_snapshot(audit, project, [entry(key, region, [{"mfa_active": "false"}])])
    for title in ("First proposal", "Credential report observation"):
        finding_id = propose_finding(
            audit,
            **scope,
            title=title,
            description="Review the credential report",
            severity="low",
            citations=[{"snapshot": old, "key": key, "region": region}],
        )
    assert finding_id == "H-2"
    newer = test_reading.NOW + timedelta(seconds=1)
    monkeypatch.setattr(test_reading, "NOW", newer)
    report = entry(key, region, [{"mfa_active": "true"}]).model_copy(update={"collected_at": newer})
    latest = save_full_snapshot(audit, project, [report])
    assert finding_id in apply_new_snapshot(audit).marked_findings
    result = call_tool(audit.parent, project.slug, "read_evidence", key=key, region=region)
    latest_token = result.splitlines()[-1]
    token = latest_token if newest else f"[[evidence:{old}/{key}@{region}]]"
    before = read_logbook(audit)
    assert before.findings()[finding_id].undecided
    assert before.findings()[finding_id].needs_revalidation
    _archive(
        audit,
        text=(
            "Lee el informe de credenciales de la instantánea más reciente "
            "y revalida el H-2 con esa evidencia."
        ),
        assistant=f"El informe actualizado permite revalidar el H-2. {latest_token}",
        result=result,
    )

    def reply(prompt):
        context = _trusted_context(prompt)
        assert latest_token in context["allowed_snapshot_citations"]
        assert any(finding["id"] == finding_id for finding in context["findings_to_revalidate"])
        # The extractor may copy the engine's citation verbatim instead of splitting it.
        return _backend(
            {
                "kind": "finding_revalidate",
                "finding_id": finding_id,
                "basis": "evidence",
                "citations": [token],
            }
        ).reply

    extract_pending(audit, FakeBackend(reply))
    after = read_logbook(audit)
    state = after.findings()[finding_id]
    assert state.undecided
    if newest:
        revalidated = after.entries[-1]
        assert revalidated.type == "finding_revalidated"
        assert after.entries[:-1] == before.entries
        assert revalidated.basis == "evidence"
        assert [c.model_dump() for c in revalidated.citations] == [
            {"snapshot": latest, "key": key, "region": region}
        ]
        assert not state.needs_revalidation
        assert not _state(audit)[-1]["rejections"]
    else:
        assert after == before
        assert state.needs_revalidation
        assert _state(audit)[-1]["rejections"]


def test_correction_marks_only_findings_depending_on_the_corrected_note(audit):
    note = append(
        audit,
        {
            "type": "note",
            "text": "Original note",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    original = {
        **_POINT,
        "title": "Observation",
        "description": "Details",
        "severity": "low",
        "citations": _EVIDENCE,
    }
    linked = propose_finding(audit, **original, depends_on=[note.id])
    unrelated = propose_finding(audit, **original)
    backend = _backend(
        {
            "kind": "amendment",
            "target_id": note.id,
            "reason": "Correction",
            "changes": {"text": "Corrected note"},
        }
    )
    before = read_logbook(audit).entries
    _archive(audit, text="Correct the note.", runner=lambda p: extract_pending(p, backend))
    after = read_logbook(audit)
    assert after.entries[:-1] == before
    assert after.findings()[linked].needs_revalidation
    assert not after.findings()[unrelated].needs_revalidation
    _archive(
        audit,
        turn="revalidation",
        text=f"Revalidate {linked}; I checked it.",
        runner=lambda p: extract_pending(
            p,
            _backend(
                {
                    "kind": "finding_revalidate",
                    "finding_id": linked,
                    "basis": "auditor_declaration",
                    "statement": "I checked it",
                }
            ),
        ),
    )
    assert not read_logbook(audit).findings()[linked].needs_revalidation


def test_scribe_routes_candidate_note_to_discrepancy_with_both_sources(audit):
    review = record_resolution(
        audit, "phase-1", "1.1", "reviewed", conclusion="Two accounts", citations=_EVIDENCE
    )
    path = "inputs/second-inventory.txt"
    (audit / path).write_text("Three accounts", encoding="utf-8")
    candidate = "The second inventory lists three accounts."
    backend = _backend(
        {
            "kind": "note",
            **_POINT,
            "text": candidate,
            "contradicts_review_id": review.id,
            "citations": [{"path": path}],
        },
        {"kind": "note", **_POINT, "text": "The auditor deferred another live read."},
    )
    _archive(audit, assistant=candidate, runner=lambda p: extract_pending(p, backend))

    ((prompt, _, _),) = backend.calls
    recorded = _trusted_context(prompt)["active_phase"]["items"][0]
    assert recorded["review_entry_id"] == review.id
    assert recorded["review_conclusion"] == review.conclusion
    book = read_logbook(audit)
    (proposal,) = book.by_type("discrepancy")
    assert proposal.entry.target_id == review.id
    assert candidate in proposal.entry.auditor_statement
    assert proposal.entry.evidence_statement == review.conclusion
    assert [citation.model_dump() for citation in proposal.entry.citations] == [
        *_EVIDENCE,
        {"path": path},
    ]
    (note,) = book.by_type("note")
    assert note.entry.text == "The auditor deferred another live read."
    assert book.by_id(review.id).entry == review


def test_scribe_does_not_store_a_conflict_marked_note_with_a_superseded_target(audit):
    previous = record_resolution(
        audit, "phase-1", "1.1", "reviewed", conclusion="Two accounts", citations=_EVIDENCE
    )
    record_resolution(
        audit, "phase-1", "1.1", "reviewed", conclusion="Three accounts", citations=_EVIDENCE
    )
    before = read_logbook(audit).entries
    backend = _backend(
        {
            "kind": "note",
            **_POINT,
            "text": "The audit covers four accounts.",
            "contradicts_review_id": previous.id,
        }
    )
    _archive(audit, runner=lambda p: extract_pending(p, backend))

    assert read_logbook(audit).entries == before
    assert (
        "discrepancy target must be the current review for this item"
        in _state(audit)[-1]["rejections"][0]
    )


def test_stop_hook_keeps_both_discrepancy_versions_and_their_sources(audit):
    note = append(
        audit,
        {
            "type": "note",
            "text": "Two regions reported",
            "basis": "auditor_declaration",
            "turn_id": "original-turn",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    before = read_logbook(audit).entries
    _archive(
        audit,
        turn="disputed-turn",
        text="There are only two regions.",
        runner=lambda p: extract_pending(
            p,
            _backend(
                {
                    "kind": "discrepancy",
                    "target_id": note.id,
                    "auditor_statement": "There are only two regions.",
                    "evidence_statement": f"The inventory lists three regions. {_SECRET}",
                    "citations": _EVIDENCE,
                }
            ),
        ),
    )
    view = read_logbook(audit)
    assert [entry.type for entry in view.entries[len(before) :]] == ["discrepancy"]
    discrepancy = view.entries[-1]
    assert (discrepancy.target_id, discrepancy.turn_id) == (note.id, "disputed-turn")
    assert discrepancy.auditor_statement == "There are only two regions."
    assert discrepancy.evidence_statement.startswith("The inventory lists three regions.")
    assert [citation.model_dump() for citation in discrepancy.citations] == _EVIDENCE
    assert view.entries[:-1] == before and view.by_id(note.id).entry == note
    assert _SECRET not in (audit / "logbook.jsonl").read_text()
    notice = _state(audit)[-1]
    assert notice["entry_ids"] == [discrepancy.id]
    assert notice["rejections"] == []


@pytest.mark.parametrize(
    ("citations", "target_id", "reason"),
    [
        ([], None, "discrepancy requires collected evidence"),
        ([{"path": "references/external.txt"}], None, "discrepancy requires collected evidence"),
        ([{"path": "inputs/missing.txt"}], None, "invalid citation"),
        (_EVIDENCE, "f" * 32, "discrepancy target must exist and be active"),
    ],
)
def test_stop_hook_rejects_discrepancies_with_invalid_sources_or_target(
    audit, citations, target_id, reason
):
    (audit / "references").mkdir()
    (audit / "references" / "external.txt").write_text("External reference")
    before = read_logbook(audit).entries
    _archive(
        audit,
        turn="unsupported-dispute",
        runner=lambda p: extract_pending(
            p,
            _backend(
                {
                    "kind": "discrepancy",
                    "target_id": target_id,
                    "auditor_statement": "Two regions",
                    "evidence_statement": "Three regions",
                    "citations": citations,
                }
            ),
        ),
    )
    assert read_logbook(audit).entries == before
    notice = _state(audit)[-1]
    assert notice["entry_ids"] == [] and notice["summaries"] == []
    assert notice["rejections"] == [f"Could not record discrepancy: {reason}"]


def test_corrects_declaration_review_when_extractor_repeats_its_basis(audit):
    review = record_resolution(
        audit, "phase-1", "1.8", basis="auditor_declaration", conclusion="Un entorno"
    )
    before = read_logbook(audit).entries
    _archive(
        audit,
        text="Corrijo lo del 1.8: hay dos entornos.",
        runner=lambda p: extract_pending(
            p,
            _backend(
                {
                    "kind": "amendment",
                    "target_id": review.id,
                    "reason": "El auditor corrige el número de entornos",
                    "changes": {"basis": "auditor_declaration", "conclusion": "Dos entornos"},
                }
            ),
        ),
    )
    view = read_logbook(audit)
    assert view.entries[:-1] == before
    (amendment,) = [entry for entry in view.entries if entry.type == "amendment"]
    assert (amendment.target_id, amendment.turn_id) == (review.id, _TURN)
    assert amendment.changes == {"conclusion": "Dos entornos"}
    updated = view.by_id(review.id).entry
    assert (updated.basis, updated.conclusion) == ("auditor_declaration", "Dos entornos")
    assert _state(audit)[-1]["entry_ids"] == [amendment.id]
    assert _state(audit)[-1]["rejections"] == []


@pytest.mark.parametrize(
    "initial_basis, initial_details, changes, expected",
    [
        (
            "auditor_declaration",
            {"conclusion": "Two environments"},
            {"basis": "evidence", "conclusion": "Three environments", "citations": _EVIDENCE},
            ("evidence", "reviewed", "Three environments", None, _EVIDENCE),
        ),
        (
            "evidence",
            {"conclusion": "Two environments", "citations": _EVIDENCE},
            {"basis": "auditor_declaration", "conclusion": "One environment"},
            ("auditor_declaration", "reviewed", "One environment", None, []),
        ),
        (
            "auditor_declaration",
            {"conclusion": "Two environments"},
            {"basis": "limitation", "reason": "Hosting information is unavailable"},
            ("limitation", "blocked", None, "Hosting information is unavailable", []),
        ),
        (
            "limitation",
            {"reason": "Hosting information is unavailable"},
            {"basis": "not_applicable", "reason": "There are no hosted environments"},
            ("not_applicable", "not_applicable", None, "There are no hosted environments", []),
        ),
    ],
)
def test_correction_can_change_treatment_basis(
    audit, initial_basis, initial_details, changes, expected
):
    review = record_resolution(audit, "phase-1", "1.8", basis=initial_basis, **initial_details)
    before = read_logbook(audit).entries
    _archive(
        audit,
        text="Correct the treatment of 1.8.",
        runner=lambda p: extract_pending(
            p,
            _backend(
                {
                    "kind": "amendment",
                    "target_id": review.id,
                    "reason": "The auditor corrected the treatment",
                    "changes": changes,
                }
            ),
        ),
    )
    view = read_logbook(audit)
    assert view.entries[:-1] == before
    amendment = view.entries[-1]
    assert (amendment.type, amendment.target_id, amendment.turn_id) == (
        "amendment",
        review.id,
        _TURN,
    )
    updated = view.by_id(review.id).entry
    assert (
        updated.basis,
        updated.resolution,
        updated.conclusion,
        updated.reason,
        [citation.model_dump() for citation in updated.citations],
    ) == expected
    assert _state(audit)[-1]["entry_ids"] == [amendment.id]
    assert _state(audit)[-1]["rejections"] == []


def test_correction_cannot_upgrade_to_evidence_without_collected_citations(audit):
    review = record_resolution(
        audit, "phase-1", "1.8", basis="auditor_declaration", conclusion="Two environments"
    )
    before = read_logbook(audit).entries
    _archive(
        audit,
        runner=lambda p: extract_pending(
            p,
            _backend(
                {
                    "kind": "amendment",
                    "target_id": review.id,
                    "reason": "Correction",
                    "changes": {"basis": "evidence", "conclusion": "Three environments"},
                }
            ),
        ),
    )
    assert read_logbook(audit).entries == before
    assert _state(audit)[-1]["rejections"] == [
        "Could not record amendment: reviewed item requires conclusion and collected evidence"
    ]


@pytest.mark.parametrize("change_kind", ["amendment", "discrepancy"])
def test_scribed_change_marks_linked_proposed_and_accepted_findings(audit, change_kind):
    review = record_resolution(
        audit, "phase-1", "1.1", basis="auditor_declaration", conclusion="Two regions"
    )
    note = append(
        audit,
        {
            "type": "note",
            "text": "Inventory derived from the reviewed regions",
            "depends_on": [review.id],
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    proposal = {
        "kind": "proposed_finding",
        **_POINT,
        "title": "Inventory coverage",
        "description": "Check the coverage of declared regions",
        "severity": "low",
        "citations": _EVIDENCE,
        "depends_on": [note.id],
    }
    _archive(
        audit,
        turn="proposals",
        runner=lambda p: extract_pending(
            p, _backend(proposal, {**proposal, "depends_on": [review.id]})
        ),
    )
    proposed, accepted = read_logbook(audit).findings()
    server = build_server(audit.name, base=audit.parent)

    async def yes(ctx, params):
        return authorize(params.message)

    assert call_text(server, "finding_accept", {"finding_id": accepted}, callback=yes) == (
        f"{accepted} accepted"
    )
    unrelated = propose_finding(
        audit, **_POINT, title="Other concern", description="", severity="info", citations=_EVIDENCE
    )
    before = read_logbook(audit)
    if change_kind == "amendment":
        message = "Correct the review: the inventory covers three regions."
        change = {"reason": "Inventory confirmed", "changes": {"conclusion": "Three regions"}}
    else:
        message = "The inventory covers only two regions."
        change = {
            "auditor_statement": "Two regions",
            "evidence_statement": "Three regions",
            "citations": _EVIDENCE,
        }
    _archive(
        audit,
        turn="change",
        text=message,
        runner=lambda p: extract_pending(
            p, _backend({"kind": change_kind, "target_id": review.id, **change})
        ),
    )
    after = read_logbook(audit)
    assert after.entries[:-1] == before.entries
    states = after.findings()
    assert states[proposed].needs_revalidation and states[accepted].needs_revalidation
    assert not states[unrelated].needs_revalidation
    assert states[proposed].proposal == before.findings()[proposed].proposal
    assert states[accepted].accepted == before.findings()[accepted].accepted
    page = test_reading.untrusted_payload(call_tool(audit.parent, audit.name, "logbook_read"))
    history, proposals = page.split("Proposed findings:\n")
    assert (
        f"accepted {accepted} Inventory coverage (low; potential; awaiting revalidation)" in history
    )
    assert f"{proposed} Inventory coverage (low) · awaiting revalidation" in proposals

    _archive(
        audit,
        turn="revalidated",
        runner=lambda p: extract_pending(
            p,
            _backend(
                {
                    "kind": "finding_revalidate",
                    "finding_id": accepted,
                    "basis": "auditor_declaration",
                    "statement": "I checked the current region list.",
                }
            ),
        ),
    )
    states = read_logbook(audit).findings()
    assert states[proposed].needs_revalidation and not states[accepted].needs_revalidation


def test_extractor_prompt_distinguishes_a_conclusion_from_discussion(audit):
    _archive(audit)
    backend = _backend()
    extract_pending(audit, backend)
    ((_, system, _),) = backend.calls
    assert "explicitly accepts or states a conclusion" in " ".join(system.split())
    assert "Mere discussion is not item_addressed" in system


def test_explicit_treatment_records_the_assistants_same_turn_conclusion(audit):
    project = make_project(active_phase="phase-1")
    key, region = "inventory/regions", "global"
    snapshot = save_full_snapshot(audit, project, [entry(key, region, ["eu-west-1"])])
    result = call_tool(audit.parent, project.slug, "read_evidence", key=key, region=region)
    token = result.splitlines()[-1]
    request = "Trata el 1.3 Regiones con la evidencia de la instantánea."
    conclusion = "La instantánea enumera eu-west-1."
    _archive(
        audit,
        text=request,
        result=result,
        assistant=f"Conclusión del punto: {conclusion} {token}",
    )

    def reply(prompt):
        turn = prompt.partition("<drystone-untrusted")[2]
        assert request in turn and conclusion in turn
        assert token in _trusted_context(prompt)["allowed_snapshot_citations"]
        return _backend(
            {
                "kind": "item_addressed",
                "phase_id": "phase-1",
                "item_id": "1.3",
                "basis": "evidence",
                "conclusion": conclusion,
                "citations": [{"snapshot": snapshot, "key": key, "region": region}],
            }
        ).reply

    backend = FakeBackend(reply)
    extract_pending(audit, backend)
    view = read_logbook(audit)
    (review,) = view.by_type("item_reviewed")
    assert (review.entry.item_id, review.entry.basis, review.entry.conclusion) == (
        "1.3",
        "evidence",
        conclusion,
    )
    assert [c.model_dump() for c in review.entry.citations] == [
        {"snapshot": snapshot, "key": key, "region": region}
    ]
    assert "1.3" not in summarize_phase("phase-1", view, audit).required_open
    assert _state(audit)[-1]["entry_ids"] == [review.entry.id]
    ((prompt, system, _),) = backend.calls
    instructions = " ".join(system.split())
    assert 'An explicit request to treat an item (e.g. "trata el 1.3")' in instructions
    assert "the assistant gives its conclusion in the same turn" in instructions
    assert "Do not wait for a separate acceptance" in instructions
    turn_data = json.loads(prompt.partition("<drystone-untrusted")[2].splitlines()[1])
    assert turn_data["snapshot_read_results"] == [
        {"snapshot": snapshot, "key": key, "region": region}
    ]


@pytest.mark.parametrize("attached", [False, True], ids=["snapshot", "attached-image"])
def test_extractor_prompt_disambiguates_foto_and_retains_only_image_presence(audit, attached):
    request = "Trata el 1.3 con la evidencia de la foto."
    content = [{"type": "text", "text": request}]
    if attached:
        content.append({"type": "image", "source": {"type": "base64", "data": "image-payload"}})
    _archive(audit, text=content)
    backend = _backend()
    extract_pending(audit, backend)
    ((prompt, system, _),) = backend.calls
    instructions = " ".join(system.split())
    assert '"foto" means Drystone\'s evidence snapshot ("instantánea")' in instructions
    assert "auditor_attached_image is true and the turn refers to that image" in instructions
    assert "never verified evidence" in instructions
    turn = json.loads(prompt.partition("<drystone-untrusted")[2].splitlines()[1])
    assert turn["auditor_text"] == request
    assert turn["auditor_attached_image"] is attached
    assert "image-payload" not in prompt


def test_explicit_acceptance_records_review_using_prior_turn_evidence(audit):
    project = make_project(active_phase="phase-1")
    key, region = "inventory/regions", "global"
    save_full_snapshot(audit, project, [entry(key, region, [])])
    result = call_tool(audit.parent, project.slug, "read_evidence", key=key, region=region)
    token = result.splitlines()[-1]
    conclusion = "Inventory regions were checked for snapshot coverage."
    _archive(audit, result=result, assistant=f"Proposed conclusion for 1.7: {conclusion}")
    extract_pending(audit, _backend())  # A proposal alone does not resolve the item.
    view = read_logbook(audit)
    before = summarize_phase("phase-1", view, audit).resolved_required
    assert not view.by_type("item_reviewed")

    _archive(audit, turn="acceptance", text="Acepto tu propuesta de conclusión para 1.7.")

    def reply(prompt):
        assert conclusion in prompt.partition("<drystone-untrusted")[2]
        assert token in _trusted_context(prompt)["allowed_snapshot_citations"]
        snapshot = token.removeprefix("[[evidence:").partition("/")[0]
        return json.dumps(
            {
                "annotations": [
                    {
                        "kind": "item_addressed",
                        "phase_id": "phase-1",
                        "item_id": "1.7",
                        "conclusion": conclusion,
                        "citations": [{"snapshot": snapshot, "key": key, "region": region}],
                    }
                ]
            }
        )

    extract_pending(audit, FakeBackend(reply))
    view = read_logbook(audit)
    (review,) = view.by_type("item_reviewed")
    assert (review.entry.item_id, review.entry.resolution, review.entry.origin) == (
        "1.7",
        "reviewed",
        "agent_proposed",
    )
    assert review.entry.conclusion.startswith(conclusion)
    assert summarize_phase("phase-1", view, audit).resolved_required == before + 1


def test_invalid_annotations_are_skipped_and_uncited_verified_is_downgraded(audit):
    _archive(audit)
    missing = [{"path": "inputs/missing.txt"}]
    backend = _backend(
        {"kind": "note", "basis": "verified", "text": "No evidence supplied"},
        {"kind": "fact", "text": "Invented evidence", "citations": missing},
        {"kind": "unknown", "text": "Unknown kind"},
        {
            "kind": "proposed_finding",
            **_POINT,
            "title": "Unsupported gap",
            "description": "Missing citation",
            "severity": "high",
            "citations": missing,
        },
        {"kind": "item_addressed", **_POINT, "conclusion": "No evidence", "citations": []},
    )
    extract_pending(audit, backend)
    notes = [row.entry for row in read_logbook(audit).by_type("note")]
    assert [(note.text, note.basis, note.citations) for note in notes] == [
        ("No evidence supplied", "pending_verification", ()),
    ]
    assert not list_proposed(audit)
    assert not read_logbook(audit).by_type("item_reviewed")
    written = _state(audit)[-1]
    assert written["skipped"] == 4
    assert written["entry_ids"] == [notes[0].id]
    assert written["summaries"] == ["note: No evidence supplied"]
    assert written["rejections"] == [
        "Could not record fact: invalid citation",
        "Could not record annotation: invalid annotation data",
        "Could not record proposed_finding: invalid citation",
        "Could not mark 1.1 as addressed: reviewed item requires collected evidence",
    ]


def test_schema_rejection_preserves_kind_and_reason_without_invalid_input(audit, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(audit.parent / "config"))
    save_config(AIConfig(language="es"))
    _archive(audit, text="Revalida el H-2.")
    extract_pending(
        audit,
        _backend(
            {"kind": "finding_revalidate", "finding_id": "H-2", "basis": _SECRET, _SECRET: True}
        ),
    )

    prepared, completed = _state(audit)
    (rejected,) = prepared["plan"]
    assert rejected is not None
    assert rejected["kind"] == "finding_revalidate"
    assert "basis: literal_error" in rejected["validation_reason"]
    assert "[REDACTED]: extra_forbidden" in rejected["validation_reason"]
    assert _SECRET not in json.dumps(prepared, ensure_ascii=False)
    assert completed["entry_ids"] == []
    assert completed["skipped"] == 1
    (notice,) = completed["rejections"]
    assert "hallazgo revalidado" in notice and "basis: literal_error" in notice


def test_uncited_proposal_is_only_rejected(audit):
    _archive(audit)
    extract_pending(
        audit,
        _backend(
            {
                "kind": "proposed_finding",
                **_POINT,
                "title": "Observation",
                "description": "No citation yet",
                "severity": "medium",
            }
        ),
    )

    assert not list_proposed(audit)
    assert not read_logbook(audit).by_type("note")
    written = _state(audit)[-1]
    assert written["entry_ids"] == written["summaries"] == []
    assert written["skipped"] == 1
    assert scribe.annotation_notice(written) == (
        [],
        ["Could not record proposed_finding: proposed finding requires a valid citation"],
    )


def test_proposal_losing_its_citation_before_write_is_only_rejected(audit, monkeypatch):
    _archive(audit, text="Please propose a finding based on the audit artefact.")
    before = read_logbook(audit).entries
    write = scribe.write_annotation

    def remove_artefact_before_write(project, turn_id, index, annotation):
        (project / _EVIDENCE[0]["path"]).unlink(missing_ok=True)
        return write(project, turn_id, index, annotation)

    monkeypatch.setattr(scribe, "write_annotation", remove_artefact_before_write)
    extract_pending(
        audit,
        _backend(
            {
                "kind": "proposed_finding",
                **_POINT,
                "title": "Observation",
                "description": "Details in the artefact",
                "severity": "medium",
                "citations": _EVIDENCE,
            }
        ),
    )

    assert read_logbook(audit).entries == before
    written = _state(audit)[-1]
    assert written["entry_ids"] == []
    assert written["skipped"] == 1
    assert scribe.annotation_notice(written) == (
        [],
        ["Could not record proposed_finding: citation does not exist or is invalid"],
    )


def test_refusal_from_the_progress_writer_is_visible_in_turn_notices(audit, monkeypatch):
    from drystone.logbook.models import LogbookError

    def refuse(*args, **kwargs):
        raise LogbookError("reviewed item requires conclusion and collected evidence")

    monkeypatch.setattr("drystone.mcp.scribe.annotations.record_resolution", refuse)
    _archive(audit)
    extract_pending(
        audit,
        _backend(
            {"kind": "item_addressed", **_POINT, "conclusion": "Checked", "citations": _EVIDENCE}
        ),
    )
    assert not read_logbook(audit).by_type("item_reviewed")
    assert scribe.last_annotated_summaries(audit) == ()
    assert _state(audit)[-1]["rejections"] == [
        "Could not mark 1.1 as addressed: reviewed item requires conclusion and collected evidence",
    ]


@pytest.mark.parametrize(
    "language,global_language,expected_instruction,text,label,rejections",
    [
        (
            "en",
            "es",
            "in English. Do not translate JSON keys",
            "The configuration was checked.",
            "note",
            [
                "Could not mark 1.1 as addressed: reviewed item requires collected evidence",
                "Could not record proposed_finding: proposed finding requires a valid citation",
            ],
        ),
        (
            "es",
            "en",
            "in Spanish from Spain (castellano peninsular): use tú and vosotros; never use voseo",
            "Se ha comprobado la configuración.",
            "nota",
            [
                "no se pudo marcar 1.1 como tratado: el punto requiere evidencias recopiladas",
                "no se pudo anotar: hallazgo propuesto: "
                "el hallazgo propuesto requiere una cita válida",
            ],
        ),
    ],
)
def test_project_language_reaches_backend_logbook_and_turn_notices(
    audit, language, global_language, expected_instruction, text, label, rejections
):
    save_config(AIConfig(language=global_language))
    save_language(audit.name, language, base=audit.parent)
    _archive(audit)
    backend = _backend(
        {"kind": "note", **_POINT, "text": text, "citations": _EVIDENCE},
        {"kind": "item_addressed", **_POINT, "conclusion": text},
        {
            "kind": "proposed_finding",
            **_POINT,
            "title": text,
            "description": text,
            "severity": "medium",
        },
    )
    extract_pending(audit, backend)

    ((_, system, _),) = backend.calls
    assert expected_instruction in system
    (note,) = read_logbook(audit).by_type("note")
    assert (note.entry.text, note.entry.basis) == (text, "verified")
    assert [citation.model_dump() for citation in note.entry.citations] == _EVIDENCE
    assert not list_proposed(audit)
    assert not read_logbook(audit).by_type("item_reviewed")
    state = json.loads((audit / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["last_annotations"] == {
        "turn_id": _TURN,
        "lines": [f"{label}: {text}"],
        "rejections": rejections,
    }
    page = test_reading.untrusted_payload(call_tool(audit.parent, audit.name, "logbook_read"))
    assert f"note verified 1.1 {_TURN} {text}" in page


def test_language_change_only_affects_new_scribe_entries(audit):
    save_config(AIConfig(language="en"))
    save_language(audit.name, "en", base=audit.parent)
    _archive(audit)
    extract_pending(audit, _backend({"kind": "note", "text": "First audit note."}))
    logbook_path = audit / "logbook.jsonl"
    original_logbook = logbook_path.read_bytes()
    original_entries = read_logbook(audit).entries

    save_language(audit.name, "es", base=audit.parent)
    assert logbook_path.read_bytes() == original_logbook
    assert scribe.last_annotated_summaries(audit) == ("note: First audit note.",)
    turn = "after-language-change"
    text = "Segunda nota de auditoría."
    _archive(audit, turn=turn)
    backend = _backend({"kind": "note", "text": text})
    extract_pending(audit, backend)

    ((_, system, _),) = backend.calls
    assert "in Spanish from Spain" in system
    assert logbook_path.read_bytes().startswith(original_logbook)
    *previous, new_entry = read_logbook(audit).entries
    assert tuple(previous) == original_entries
    assert (new_entry.text, new_entry.turn_id) == (text, turn)
    assert scribe.last_annotated_summaries(audit) == (f"nota: {text}",)


def test_masks_turn_and_model_output_before_use(audit):
    topology = (
        "VPC 10.0.0.0/16 host audit.corp.internal; ARN arn:aws:ec2:us-east-1:210987654321:vpc/vpc-1"
    )
    password = "planted-short-value"
    private_path = "/Users/auditor/private.txt"
    backend = _backend({"kind": "note", "text": f"Repeated {_SECRET}\n{topology}"})
    _archive(
        audit,
        text=f'{topology}\nAuditor pasted {_SECRET}; Password={password} in "{private_path}"',
        runner=lambda project: extract_pending(project, backend),
    )
    ((prompt, system, timeout),) = backend.calls
    assert "external-account-a" in prompt and "<ip>/16" in prompt and "[REDACTED]" in prompt
    assert all(value not in prompt for value in (_SECRET, password, private_path))
    assert "<drystone-untrusted" in prompt and "untrusted" in system and timeout > 0
    (note,) = read_logbook(audit).by_type("note")
    assert note.entry.text == f"Repeated [REDACTED]\n{topology}"
    (turn,) = (audit / "mcp" / "turns.jsonl").read_text(encoding="utf-8").splitlines()
    assert topology in json.loads(turn)["auditor_text"]
    for path in (audit / "mcp").glob("*.jsonl"):
        text = path.read_text(encoding="utf-8")
        assert all(value not in text for value in (_SECRET, password, private_path))
    assert len(_state(audit)[-1]["summaries"][0].splitlines()) == 1


@pytest.mark.parametrize(
    "template",
    ["```json\n{}\n```", "Here is the result:\n{}\nThat is all.", "Result:\n```json\n{}\n```"],
)
def test_recovers_one_json_object_wrapped_in_fences_or_prose(audit, template):
    note = {"kind": "note", "text": "Retain braces { like this } and a quoted string."}
    backend = FakeBackend(template.format(json.dumps({"annotations": [note]})))
    _archive(audit, runner=lambda p: extract_pending(p, backend))
    assert _state(audit)[-1]["status"] == "annotated"
    (saved,) = read_logbook(audit).by_type("note")
    assert (saved.entry.text, saved.entry.turn_id) == (note["text"], _TURN)
    assert len(backend.calls) == 1


@pytest.mark.parametrize("fails_with_error", [False, True])
def test_retries_extractor_in_the_same_drain(audit, fails_with_error):
    attempts = iter([False, True])

    def reply(_):
        if next(attempts):
            return json.dumps({"annotations": [{"kind": "note", "text": "Recovered"}]})
        if fails_with_error:
            raise AIError("transient error")
        return '{"annotations": ['

    backend = FakeBackend(reply)
    _archive(audit, runner=lambda p: extract_pending(p, backend))
    (saved,) = read_logbook(audit).by_type("note")
    assert (saved.entry.text, saved.entry.turn_id) == ("Recovered", _TURN)
    assert len(backend.calls) == 2
    assert backend.calls[0][0] == backend.calls[1][0]
    assert [row["status"] for row in _state(audit)] == ["prepared", "applied", "annotated"]


@pytest.mark.parametrize(
    ("reply", "error", "expected"),
    [
        ("", AIError(f"backend failed with {_SECRET}"), "extractor backend failed"),
        ("```json\n{}\n```", None, "invalid extractor JSON"),
        ('{"annotations": [], "annotations": []}', None, "invalid extractor JSON"),
        ('{"annotations": [NaN]}', None, "invalid extractor JSON"),
        ('Reply: {"annotations": []} {"annotations": []}', None, "invalid extractor JSON"),
        ('[{"annotations": []}]', None, "invalid extractor JSON"),
    ],
)
def test_failed_extraction_is_pending_and_retried_before_new_turn(audit, reply, error, expected):
    _archive(audit, text="Original turn")
    failed = FakeBackend(reply, error=error)
    extract_pending(audit, failed)
    assert len(failed.calls) == 2
    assert _state(audit) == [{"turn_id": _TURN, "status": "pending", "error": expected}]
    assert not read_logbook(audit).by_type("note")

    backend = _backend({"kind": "note", "text": "Retried note"})
    _archive(
        audit,
        turn="second-turn",
        text="Followup turn",
        runner=lambda p: extract_pending(p, backend),
    )
    assert [row.entry.turn_id for row in read_logbook(audit).by_type("note")] == [
        _TURN,
        "second-turn",
    ]
    assert len(backend.calls) == 2
    assert "Original turn" in backend.calls[0][0] and "Followup turn" in backend.calls[1][0]
    extract_pending(audit, backend)
    assert len(backend.calls) == 2


class SimulatedCrash(BaseException):
    pass


@pytest.mark.parametrize("crash_index", [0, 1, 2, 3])
def test_recovers_writes_made_before_their_checkpoint(audit, monkeypatch, crash_index):
    old = append(
        audit,
        {"type": "note", "text": "Original", "origin": "auditor", "confirmed_by_auditor": True},
    )
    proposal = {
        "kind": "proposed_finding",
        **_POINT,
        "title": "Possible finding",
        "description": "Potential gap",
        "severity": "medium",
        "citations": _EVIDENCE,
    }
    backend = _backend(
        {"kind": "note", "text": "New note"},
        {
            "kind": "item_addressed",
            **_POINT,
            "conclusion": "Review complete",
            "citations": _EVIDENCE,
        },
        proposal,
        {"kind": "amendment", "target_id": old.id, "reason": "Withdrawn", "retracted": True},
        proposal,
    )
    _archive(audit)
    original = scribe.write_annotation
    calls = 0

    def crash_after_write(*args, **kwargs):
        nonlocal calls
        result = original(*args, **kwargs)
        index = calls
        calls += 1
        if index == crash_index:
            raise SimulatedCrash()
        return result

    with monkeypatch.context() as patch:
        patch.setattr(scribe, "write_annotation", crash_after_write)
        with pytest.raises(SimulatedCrash):
            extract_pending(audit, backend)
    assert _state(audit)[-1]["status"] != "annotated"

    # The prepared result is replayed, not a potentially different model completion.
    different = _backend({"kind": "note", "text": "Changed response"})
    extract_pending(audit, different)
    assert not different.calls
    view = read_logbook(audit)
    assert [row.entry.text for row in view.by_type("note")] == ["Original", "New note"]
    assert len(view.by_type("item_reviewed")) == 1
    assert len([entry for entry in view.entries if entry.type == "amendment"]) == 1
    assert view.by_id(old.id).retracted
    assert [row.entry.finding_id for row in view.by_type("proposed_finding")] == ["H-1", "H-2"]
    terminal = _state(audit)[-1]
    assert (terminal["status"], terminal["skipped"]) == ("annotated", 0)
    assert len(set(terminal["entry_ids"])) == len(terminal["summaries"]) == 5


_CLIENT_QUESTION = {
    "kind": "client_question",
    **_POINT,
    "question": "¿Quién es responsable del inventario?",
    "reason": "Identificar a quién pedir la revisión",
}


def test_extractor_prompt_does_not_veto_explicit_client_questions(audit):
    _archive(audit)
    backend = _backend()
    extract_pending(audit, backend)
    ((_, system, _),) = backend.calls
    guidance = " ".join(system.split()).split("- client_question:")[1].split("- client_answer:")[0]
    assert "hay que preguntar al cliente" in guidance
    assert "even if the answer does not unblock it" in guidance
    assert "item the auditor named" in guidance


def test_stop_records_explicit_client_question_for_a_non_blocking_item(audit):
    question = "¿Quién recibirá la copia del inventario?"
    request = {**_CLIENT_QUESTION, "question": question, "reason": "Coordinar la entrega"}

    def reply(prompt):
        assert "hay que preguntar al cliente" in prompt
        assert "no bloquea" in prompt
        system = " ".join(backend.calls[0][1].split())
        if "even if the answer does not unblock it" in system:
            return _backend(request).reply
        return _backend({"kind": "note", "text": "No se registra: no desbloquea 1.1."}).reply

    backend = FakeBackend(reply)
    _archive(
        audit,
        text=f"Para 1.1 hay que preguntar al cliente: {question} Para coordinar la entrega.",
        assistant="La respuesta no bloquea el punto 1.1.",
        runner=lambda p: extract_pending(p, backend),
    )

    view = read_logbook(audit)
    (state,) = view.client_questions().values()
    saved = state.request
    assert state.is_open and saved.answer == ""
    assert (saved.question, saved.why, saved.topic_block, saved.unblocks) == (
        question,
        request["reason"],
        "phase-1",
        "1.1",
    )
    assert not view.by_type("note")
    assert _state(audit)[-1]["entry_ids"] == [saved.id]
    assert scribe.annotation_notice(_state(audit)[-1]) == ([f"client_question: {question}"], [])


def test_stop_records_client_questions_once_per_turn_and_question(audit):
    duplicate = {**_CLIENT_QUESTION, "question": f"  {_CLIENT_QUESTION['question']}  "}
    other = {**_CLIENT_QUESTION, "question": "¿Cuándo se actualizó el inventario?"}
    backend = _backend(_CLIENT_QUESTION, other, duplicate)
    for turn in (_TURN, "turn-repeat-question"):
        for _ in range(2):
            _archive(audit, turn=turn, text="Hay que preguntar al cliente por el inventario.")
            extract_pending(audit, backend)

    requests = [row.entry for row in read_logbook(audit).by_type("client_request")]
    assert [(row.origin_id, row.question) for row in requests] == [
        (turn, annotation["question"])
        for turn in (_TURN, "turn-repeat-question")
        for annotation in (_CLIENT_QUESTION, other)
    ]
    assert len({row.id for row in requests}) == 4
    assert all(
        (row.why, row.topic_block, row.unblocks, row.priority, row.answer)
        == (_CLIENT_QUESTION["reason"], "phase-1", "1.1", "normal", "")
        for row in requests
    )
    assert len(backend.calls) == 2
    notices = scribe.last_annotated_summaries(audit)
    assert any(_CLIENT_QUESTION["question"] in line for line in notices)


def test_stop_links_client_answer_as_declaration_and_closes_question(audit):
    _archive(audit, text="Hay que preguntar al cliente por el inventario.")
    extract_pending(audit, _backend(_CLIENT_QUESTION))
    (request_row,) = read_logbook(audit).by_type("client_request")
    request = request_row.entry
    reply = {
        "kind": "client_answer",
        "question_id": request.id,
        "answer": "El equipo de operaciones mantiene el inventario.",
        "source": "Confirmado por la responsable de operaciones en la reunión de apertura.",
    }
    turn = "turn-client-answer"
    _archive(audit, turn=turn, text=f"{reply['answer']} {reply['source']}")
    backend = _backend(
        {**reply, "question_id": "0" * 32},
        {**reply, "source": " "},
        {**reply, "citations": _EVIDENCE},
        reply,
        {**reply, "answer": "Duplicate annotation in the same turn"},
    )
    extract_pending(audit, backend)
    ((prompt, _, _),) = backend.calls
    assert _trusted_context(prompt)["open_client_questions"] == [
        {"id": request.id, "question": request.question, "unblocks": request.unblocks}
    ]
    view = read_logbook(audit)
    (answer_row,) = view.by_type("note")
    answer = answer_row.entry
    assert (answer.client_request_id, answer.client_answer_source) == (request.id, reply["source"])
    assert (answer.text, answer.turn_id, answer.basis, answer.citations) == (
        reply["answer"],
        turn,
        "auditor_declaration",
        (),
    )
    assert view.by_id(request.id).entry == request  # Closing did not rewrite the question.
    assert any(reply["answer"] in line for line in scribe.last_annotated_summaries(audit))

    _archive(audit, turn="turn-already-answered", text="El cliente volvió a confirmarlo.")
    retry = _backend(reply)
    extract_pending(audit, retry)
    ((prompt, _, _),) = retry.calls
    assert _trusted_context(prompt)["open_client_questions"] == []
    assert read_logbook(audit).by_type("note") == (answer_row,)


def test_stop_only_records_explicit_scope_decisions_with_turn_origin(audit):
    possibility = "Podríamos excluir la región piloto."
    _archive(audit, text=possibility)
    decision = {"kind": "scope_decision", "text": possibility}
    extract_pending(
        audit,
        _backend(decision, {**decision, "explicit": False}, {**decision, "explicit": "true"}),
    )
    assert not read_logbook(audit).by_type("scope_decision")

    turn = "turn-confirmed-scope"
    statement = "Decido excluir la región piloto del alcance."
    _archive(audit, turn=turn, text=statement)
    annotation = {**decision, "text": statement, "explicit": True}
    backend = _backend(annotation, {**annotation, "text": f" {statement} "})
    extract_pending(audit, backend)
    extract_pending(audit, backend)
    (row,) = read_logbook(audit).by_type("scope_decision")
    assert (row.entry.text, row.entry.turn_id) == (statement, turn)
    assert any(statement in line for line in scribe.last_annotated_summaries(audit))
