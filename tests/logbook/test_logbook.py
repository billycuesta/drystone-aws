"""Focused acceptance tests for the append-only project logbook."""

import json
import os
import stat
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest

import drystone.logbook.store as store
from drystone.logbook.citations import (
    ArtefactCitation,
    SnapshotCitation,
    check_citation,
    read_citation_text,
)
from drystone.logbook.models import LogbookError
from drystone.logbook.store import append, read_logbook


def evidence(project: Path, status: str = "collected") -> None:
    path = project / "snapshots" / "one" / "evidence" / "iam" / "users" / "global.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "key": "iam/users",
                "region": "global",
                "status": status,
                "data": {} if status == "collected" else None,
                "api_calls": ["iam:ListUsers"],
                "error_code": None if status == "collected" else "Denied",
                "error_message": None if status == "collected" else "Denied",
                "collected_at": datetime.now(UTC).isoformat(),
            }
        )
    )


def test_pre_t7g_note_without_basis_remains_readable(tmp_path):
    row = {
        "schema_version": 1,
        "seq": 1,
        "id": "a" * 32,
        "ts": datetime.now(UTC).isoformat(),
        "type": "note",
        "text": "legacy note",
        "citations": [],
        "origin": "auditor",
        "confirmed_by_auditor": True,
        "depends_on": [],
    }
    raw = json.dumps(row, separators=(",", ":")) + "\n"
    path = tmp_path / "logbook.jsonl"
    path.write_text(raw, encoding="utf-8")

    loaded = read_logbook(tmp_path).entries
    assert len(loaded) == 1
    assert loaded[0].basis is None
    assert loaded[0].turn_id is None
    assert loaded[0].text == "legacy note"

    append(tmp_path, {**note(), "basis": "inferred", "turn_id": "turn-1"})
    loaded = read_logbook(tmp_path).entries
    assert len(loaded) == 2
    assert loaded[0].basis is None
    assert loaded[0].text == "legacy note"
    assert path.read_text(encoding="utf-8").splitlines(keepends=True)[0] == raw


def test_predefined_metadata_round_trips_without_changing_legacy_proposals(tmp_path):
    legacy = {
        "schema_version": 1,
        "seq": 1,
        "id": "a" * 32,
        "ts": datetime.now(UTC).isoformat(),
        "type": "proposed_finding",
        "finding_id": "H-1",
        "phase_id": "phase-4",
        "item_id": "4.5",
        "title": "Legacy proposal",
        "description": "No engine metadata",
        "severity": "medium",
    }
    raw = json.dumps(legacy).encode() + b"\n"
    book = tmp_path / "logbook.jsonl"
    book.write_bytes(raw)
    payload = {key: legacy[key] for key in ("type", "phase_id", "item_id", "severity")}
    payload.update(
        title="Predefined proposal",
        description="Engine-generated",
        origin="engine_proposed",
        category="weak_password_policy",
    )
    with pytest.raises(LogbookError, match="requires collected snapshot evidence"):
        append(tmp_path, payload)
    citation = {"snapshot": "one", "key": "iam/users", "region": "global"}
    evidence(tmp_path, status="access_denied")
    with pytest.raises(LogbookError, match="requires collected snapshot evidence"):
        append(tmp_path, {**payload, "citations": [citation]})
    evidence(tmp_path)
    written = append(tmp_path, {**payload, "citations": [citation]})

    log = read_logbook(tmp_path)
    assert not log.problems
    assert book.read_bytes().startswith(raw)
    assert list(log.findings()) == ["H-1", "H-2"]
    old, engine = (state.proposal for state in log.findings().values())
    assert (old.origin, old.category) == ("agent_proposed", None)
    assert engine == written
    assert (engine.origin, engine.category) == ("engine_proposed", "weak_password_policy")


def test_note_preserves_explicit_epistemic_basis_and_originating_turn(tmp_path):
    entry = append(
        tmp_path,
        {**note(), "basis": "inferred", "turn_id": "turn-42"},
    )
    loaded = read_logbook(tmp_path).by_id(entry.id).entry
    assert loaded.basis == "inferred"
    assert loaded.turn_id == "turn-42"


def test_verified_note_requires_citation(tmp_path):
    with pytest.raises(LogbookError):
        append(tmp_path, {**note(), "basis": "verified"})


def note(text="first", citations=()):
    return {
        "type": "note",
        "text": text,
        "citations": citations,
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }


def reviewed(citations=None, **overrides):
    value = {
        "type": "item_reviewed",
        "phase_id": "1",
        "item_id": "1.1",
        "resolution": "reviewed",
        "conclusion": "checked",
        "citations": citations
        if citations is not None
        else [{"snapshot": "one", "key": "iam/users", "region": "global"}],
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }
    value.update(overrides)
    return value


def blocked(citations=(), **overrides):
    value = {
        "type": "item_reviewed",
        "phase_id": "1",
        "item_id": "1.1",
        "resolution": "blocked",
        "reason": "access unavailable",
        "citations": citations,
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }
    value.update(overrides)
    return value


def amendment(target_id, **kwargs):
    return {
        "type": "amendment",
        "target_id": target_id,
        "reason": "correction",
        "origin": "auditor",
        "confirmed_by_auditor": True,
        **kwargs,
    }


def test_judgement_rejects_unknown_dependency(tmp_path):
    with pytest.raises(LogbookError, match="existing entry"):
        append(tmp_path, {**note("dependent"), "depends_on": ("f" * 32,)})


def test_judgement_accepts_existing_dependency(tmp_path):
    first = append(tmp_path, note("basis"))
    dependent = append(tmp_path, {**note("dependent"), "depends_on": (first.id,)})
    assert dependent.depends_on == (first.id,)


def test_append_accepts_dependency_chain_longer_than_recursion_limit(tmp_path):
    timestamp = datetime.now(UTC).isoformat()
    rows = []
    for seq in range(1, 1102):
        rows.append(
            {
                "schema_version": 1,
                "seq": seq,
                "id": f"{seq:032x}",
                "ts": timestamp,
                "type": "note",
                "text": f"chain entry {seq}",
                "citations": [],
                "origin": "auditor",
                "confirmed_by_auditor": True,
                "depends_on": [] if seq == 1101 else [f"{seq + 1:032x}"],
            }
        )
    (tmp_path / "logbook.jsonl").write_text(
        "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows),
        encoding="utf-8",
    )

    tail = append(tmp_path, {**note("tail"), "depends_on": (f"{1101:032x}",)})

    assert tail.seq == 1102
    assert tail.depends_on == (f"{1101:032x}",)
    assert read_logbook(tmp_path).entries[-1].id == tail.id


def test_hypothesis_round_trips_and_defaults_open(tmp_path):
    evidence(tmp_path)
    basis = append(tmp_path, note("basis"))
    finding = append(
        tmp_path,
        {
            "type": "finding",
            "title": "F",
            "severity": "low",
            "verification": "potential",
            "affected_resources": (),
            "description": "d",
            "rationale": "r",
            "citations": [{"snapshot": "one", "key": "iam/users", "region": "global"}],
            "reproduction_steps": (),
            "recommendation": "fix",
            "status": "open",
            "phase_id": "1",
            "item_id": "1.1",
            "severity_change_condition": "c",
            "confirmation_query": "q",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    hypothesis = append(
        tmp_path,
        {
            "type": "hypothesis",
            "statement": "maybe",
            "indications": ({"text": "indication", "citations": (), "depends_on": (basis.id,)},),
            "unconfirmed": "unknown",
            "confirm_by": "check it",
            "finding_ids": (finding.id,),
            "phase_id": "1",
            "item_id": "1.1",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    assert read_logbook(tmp_path).by_id(hypothesis.id).entry.status == "open"
    append(tmp_path, amendment(basis.id, retracted=True))
    current = read_logbook(tmp_path).by_id(hypothesis.id)
    assert current.entry.indications == ()
    assert store.claim_status(read_logbook(tmp_path), hypothesis.id).reevaluate


def test_claim_status_reports_transitive_dependents(tmp_path):
    root = append(tmp_path, note("root"))
    middle = append(tmp_path, {**note("middle"), "depends_on": (root.id,)})
    leaf = append(tmp_path, {**note("leaf"), "depends_on": (middle.id,)})
    view = read_logbook(tmp_path)
    assert store.dependents(view, root.id) == (middle.id, leaf.id)
    assert store.claim_status(view, leaf.id).needs_correction is False


def test_retracted_dependency_needs_correction(tmp_path):
    root = append(tmp_path, note("root"))
    dependent = append(tmp_path, {**note("dependent"), "depends_on": (root.id,)})
    append(tmp_path, amendment(root.id, retracted=True))
    status = store.claim_status(read_logbook(tmp_path), dependent.id)
    assert status.valid and status.needs_correction
    assert status.reasons


def test_snapshot_citation_reports_collected_status(tmp_path):
    evidence(tmp_path)
    result = check_citation(
        tmp_path, SnapshotCitation(snapshot="one", key="iam/users", region="global")
    )
    assert result.exists and result.status == "collected"


def test_snapshot_citation_reports_access_denied_status(tmp_path):
    evidence(tmp_path, "access_denied")
    result = check_citation(
        tmp_path, SnapshotCitation(snapshot="one", key="iam/users", region="global")
    )
    assert result.exists and result.status == "access_denied"


def test_snapshot_citation_reports_missing_snapshot(tmp_path):
    result = check_citation(
        tmp_path, SnapshotCitation(snapshot="missing", key="iam/users", region="global")
    )
    assert not result.exists


def test_snapshot_citation_reports_missing_key(tmp_path):
    evidence(tmp_path)
    result = check_citation(
        tmp_path, SnapshotCitation(snapshot="one", key="iam/roles", region="global")
    )
    assert not result.exists


def test_artefact_citation_accepts_files_only_in_allowed_evidence_roots(tmp_path):
    (tmp_path / "live").mkdir()
    (tmp_path / "live" / "output.txt").write_text("ok")
    assert check_citation(tmp_path, ArtefactCitation(path="live/output.txt")).exists
    for path in ("project.json", "context.json", "logbook.jsonl", "other/output.txt"):
        with pytest.raises(ValueError):
            ArtefactCitation(path=path)


@pytest.mark.parametrize("path", ["../outside", "/outside", "live\\output.txt"])
def test_artefact_citation_rejects_unsafe_paths(path):
    with pytest.raises(ValueError):
        ArtefactCitation(path=path)


def test_artefact_citation_reports_missing_file(tmp_path):
    (tmp_path / "live").mkdir()
    result = check_citation(tmp_path, ArtefactCitation(path="live/missing.txt"))
    assert not result.exists


def test_artefact_citation_refuses_symlinked_file_inside_live(tmp_path):
    (tmp_path / "live").mkdir()
    target = tmp_path / "target.txt"
    target.write_text("outside evidence directory")
    (tmp_path / "live" / "linked.txt").symlink_to(target)
    result = check_citation(tmp_path, ArtefactCitation(path="live/linked.txt"))
    assert not result.exists


def test_snapshot_citation_refuses_symlinked_snapshot_directory(tmp_path):
    evidence(tmp_path)
    snapshots = tmp_path / "snapshots"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evidence").mkdir()
    (snapshots / "linked").symlink_to(outside, target_is_directory=True)
    result = check_citation(
        tmp_path, SnapshotCitation(snapshot="linked", key="iam/users", region="global")
    )
    assert not result.exists


def test_live_read_command_result_flags_and_legacy_loading(tmp_path):
    (tmp_path / "live").mkdir()
    (tmp_path / "live" / "result.json").write_text("{}")
    citation = {"path": "live/result.json"}
    current = append(
        tmp_path,
        {
            "type": "live_read",
            "text": "AWS read",
            "citations": [citation],
            "command": "aws sts get-caller-identity",
            "exit_code": 0,
            "outcome": "success",
            "flags": ["scripted", "approved"],
        },
    )
    assert current.command == "aws sts get-caller-identity"
    assert current.exit_code == 0 and current.outcome == "success"
    assert current.flags == ("scripted", "approved")
    assert current.citations == (ArtefactCitation(path="live/result.json"),)

    legacy = append(tmp_path, {"type": "live_read", "text": "earlier read"})
    log_path = tmp_path / "logbook.jsonl"
    rows = [json.loads(row) for row in log_path.read_text().splitlines()]
    for field in ("command", "exit_code", "outcome", "flags"):
        rows[-1].pop(field, None)
    log_path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    loaded = read_logbook(tmp_path)
    assert not loaded.problems
    assert loaded.by_id(current.id).entry.command == current.command
    assert loaded.by_id(current.id).entry.flags == current.flags
    old = loaded.by_id(legacy.id).entry
    assert old.command is None and old.exit_code is None and old.outcome is None
    assert old.flags == ()


def test_project_created_requires_creation_details(tmp_path):
    with pytest.raises(LogbookError):
        append(tmp_path, {"type": "project_created"})


def test_project_created_records_project_details(tmp_path):
    entry = append(
        tmp_path,
        {
            "type": "project_created",
            "name": "Example",
            "account_id": "123456789012",
            "regions": ["us-east-1"],
            "framework": "none",
            "profile": None,
        },
    )
    assert entry.name == "Example"
    assert entry.account_id == "123456789012"
    assert entry.regions == ("us-east-1",)
    assert entry.framework == "none" and entry.profile is None


def test_judgement_without_auditor_confirmation_is_refused(tmp_path):
    with pytest.raises(LogbookError):
        append(tmp_path, {**note(), "confirmed_by_auditor": False})


def test_reviewed_item_without_conclusion_is_refused(tmp_path):
    evidence(tmp_path)
    with pytest.raises(LogbookError):
        append(tmp_path, reviewed(conclusion=""))


def test_reviewed_item_without_citation_is_refused(tmp_path):
    with pytest.raises(LogbookError):
        append(tmp_path, reviewed(citations=[]))


def test_reviewed_item_with_only_access_denied_citation_is_refused(tmp_path):
    evidence(tmp_path, "access_denied")
    with pytest.raises(LogbookError):
        append(tmp_path, reviewed())


def test_reviewed_item_with_good_and_missing_citations_is_refused(tmp_path):
    evidence(tmp_path)
    with pytest.raises(LogbookError):
        append(
            tmp_path,
            reviewed(
                citations=[
                    {"snapshot": "one", "key": "iam/users", "region": "global"},
                    {"snapshot": "missing", "key": "iam/users", "region": "global"},
                ]
            ),
        )


def test_blocked_item_without_reason_is_refused(tmp_path):
    with pytest.raises(LogbookError):
        append(tmp_path, blocked(reason=""))


def test_not_applicable_item_without_reason_is_refused(tmp_path):
    with pytest.raises(LogbookError):
        append(
            tmp_path,
            blocked(resolution="not_applicable", reason=""),
        )


def test_blocked_item_with_access_denied_citation_is_accepted(tmp_path):
    evidence(tmp_path, "access_denied")
    entry = append(
        tmp_path,
        blocked([{"snapshot": "one", "key": "iam/users", "region": "global"}]),
    )
    assert entry.resolution == "blocked"


def test_blocked_item_with_missing_citation_is_refused(tmp_path):
    with pytest.raises(LogbookError):
        append(
            tmp_path,
            blocked([{"snapshot": "missing", "key": "iam/users", "region": "global"}]),
        )


@pytest.mark.parametrize(
    ("basis", "resolution", "details"),
    [
        ("evidence", "reviewed", reviewed()),
        ("auditor_declaration", "reviewed", reviewed(citations=[], conclusion="Client confirmed")),
        ("not_applicable", "not_applicable", blocked(reason="Out of scope")),
        ("limitation", "blocked", blocked(reason="Access unavailable")),
    ],
)
def test_item_treatment_round_trips_with_basis(tmp_path, basis, resolution, details):
    evidence(tmp_path)
    payload = {key: value for key, value in details.items() if key != "resolution"}
    entry = append(tmp_path, {**payload, "basis": basis})
    loaded = read_logbook(tmp_path).by_id(entry.id).entry
    assert (loaded.basis, loaded.resolution) == (basis, resolution)


@pytest.mark.parametrize(
    ("resolution", "basis"),
    [("reviewed", "evidence"), ("not_applicable", "not_applicable"), ("blocked", "limitation")],
)
def test_legacy_item_review_infers_basis_without_rewriting(tmp_path, resolution, basis):
    payload = reviewed() if resolution == "reviewed" else blocked(resolution=resolution)
    raw = json.dumps({**payload, "seq": 1, "id": "a" * 32, "ts": datetime.now(UTC).isoformat()})
    path = tmp_path / "logbook.jsonl"
    path.write_text(raw + "\n")
    assert read_logbook(tmp_path).entries[0].basis == basis
    assert path.read_text() == raw + "\n"


def test_declaration_without_statement_is_refused(tmp_path):
    with pytest.raises(LogbookError, match="requires a statement"):
        append(tmp_path, reviewed(citations=[], basis="auditor_declaration", conclusion=" "))


@pytest.mark.parametrize("url", ["http://example.com/reference", "https://example.com/docs?q=one"])
def test_external_reference_note_round_trips_with_original_url(tmp_path, url):
    entry = append(tmp_path, {**note(), "basis": "external_reference", "url": url})
    loaded = read_logbook(tmp_path).by_id(entry.id).entry
    assert (loaded.basis, loaded.url, loaded.citations) == ("external_reference", url, ())


@pytest.mark.parametrize("url", [None, "", "https://", "ftp://example.com/docs", "/relative"])
def test_external_reference_note_requires_an_http_url(tmp_path, url):
    with pytest.raises(LogbookError, match="requires an HTTP or HTTPS URL"):
        append(tmp_path, {**note(), "basis": "external_reference", "url": url})


def test_external_reference_file_is_not_itself_collected_evidence(tmp_path):
    (tmp_path / "references").mkdir()
    (tmp_path / "references" / "reference.md").write_text("Vendor documentation")
    reference = {"path": "references/reference.md"}
    with pytest.raises(LogbookError, match="requires conclusion and collected evidence"):
        append(tmp_path, reviewed(citations=[reference]))
    evidence(tmp_path)
    good = {"snapshot": "one", "key": "iam/users", "region": "global"}
    assert append(tmp_path, reviewed(citations=[reference, good])).basis == "evidence"


def test_note_with_missing_citation_is_refused(tmp_path):
    with pytest.raises(LogbookError):
        append(tmp_path, note(citations=[{"path": "live/missing.txt"}]))


def test_lead_with_missing_citation_is_refused(tmp_path):
    with pytest.raises(LogbookError):
        append(
            tmp_path,
            {
                "type": "lead",
                "text": "unverified lead",
                "citations": [{"path": "references/missing.md"}],
                "origin": "auditor",
                "confirmed_by_auditor": True,
            },
        )


def test_artefact_citation_outside_evidence_roots_is_rejected_as_malformed(tmp_path):
    with pytest.raises((LogbookError, ValueError)):
        append(tmp_path, note(citations=[{"path": "project.json"}]))


def _finding_payload():
    return {
        "type": "finding",
        "title": "Example",
        "severity": "low",
        "verification": "potential",
        "affected_resources": ["resource"],
        "description": "description",
        "rationale": "rationale",
        "citations": [{"snapshot": "one", "key": "iam/users", "region": "global"}],
        "reproduction_steps": ["read"],
        "recommendation": "recommendation",
        "status": "open",
        "phase_id": "1",
        "item_id": "1.1",
        "severity_change_condition": "new evidence",
        "confirmation_query": "verify",
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }


def test_finding_requires_collected_evidence(tmp_path):
    evidence(tmp_path, "access_denied")
    with pytest.raises(LogbookError):
        append(tmp_path, _finding_payload())


def test_finding_with_collected_evidence_is_accepted(tmp_path):
    evidence(tmp_path)
    finding = append(tmp_path, _finding_payload())
    assert finding.type == "finding"


def test_amendment_changes_must_validate_against_target_model(tmp_path):
    original = append(tmp_path, note())
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(original.id, changes={"unknown_field": "no"}))


def test_amendment_target_must_exist(tmp_path):
    with pytest.raises(LogbookError):
        append(tmp_path, amendment("missing", changes={"text": "replacement"}))


def test_amendment_cannot_target_an_amendment(tmp_path):
    original = append(tmp_path, note())
    first = append(tmp_path, amendment(original.id, changes={"text": "updated"}))
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(first.id, changes={"text": "invalid"}))


def test_amendment_changes_are_applied_in_sequence_order(tmp_path):
    original = append(tmp_path, note())
    first = append(tmp_path, amendment(original.id, changes={"text": "second"}))
    second = append(tmp_path, amendment(original.id, changes={"text": "third"}))
    current = read_logbook(tmp_path).by_id(original.id)
    assert current.entry.text == "third"
    assert current.amendment_ids == (first.id, second.id)


def test_retraction_preserves_original_and_records_amendment_id(tmp_path):
    original = append(tmp_path, note())
    retract = append(tmp_path, amendment(original.id, retracted=True))
    view = read_logbook(tmp_path)
    assert original in view.entries
    current = view.by_id(original.id)
    assert current.retracted
    assert current.amendment_ids == (retract.id,)


@pytest.mark.parametrize(
    "target_type,changes,retracted",
    [
        ("phase_started", None, True),
        ("phase_closed", {"declared_limitations": ["1.1"]}, False),
        ("phase_closed", None, True),
        ("project_created", {"name": "Rewritten"}, False),
    ],
)
def test_writer_rejects_amendments_to_system_entries(tmp_path, target_type, changes, retracted):
    if target_type == "phase_started":
        target = append(tmp_path, {"type": target_type, "phase_id": "1"})
    elif target_type == "phase_closed":
        target = append(
            tmp_path,
            {"type": target_type, "phase_id": "1", "declared_limitations": ["1.2"]},
        )
    else:
        target = append(
            tmp_path,
            {
                "type": target_type,
                "name": "Example",
                "account_id": "123456789012",
                "regions": ["us-east-1"],
                "framework": "none",
                "profile": None,
            },
        )
    kwargs = {"retracted": True} if retracted else {"changes": changes}
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(target.id, **kwargs))


def test_writer_rejects_retracting_a_project_created_entry(tmp_path):
    target = append(
        tmp_path,
        {
            "type": "project_created",
            "name": "Example",
            "account_id": "123456789012",
            "regions": ["us-east-1"],
            "framework": "none",
            "profile": None,
        },
    )
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(target.id, retracted=True))


@pytest.mark.parametrize("field,value", [("phase_id", "phase-2"), ("item_id", "1.8")])
def test_writer_rejects_amendment_moving_review_to_another_point(tmp_path, field, value):
    target = append(tmp_path, blocked())
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(target.id, changes={field: value}))


def test_reader_reports_and_ignores_amendment_to_system_entry(tmp_path):
    path = tmp_path / "logbook.jsonl"
    target_id = "b" * 32
    legacy = {
        "seq": 1,
        "id": target_id,
        "ts": datetime.now(UTC).isoformat(),
        "type": "phase_closed",
        "phase_id": "1",
        "verdict": "partial",
        "reason": "incomplete",
    }
    path.write_text(json.dumps(legacy) + "\n")
    row = {
        "schema_version": 1,
        "seq": 2,
        "id": "a" * 32,
        "ts": datetime.now(UTC).isoformat(),
        "type": "amendment",
        "target_id": target_id,
        "reason": "old invalid amendment",
        "changes": {"declared_limitations": ["1.1"]},
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }
    with (tmp_path / "logbook.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row) + "\n")
    view = read_logbook(tmp_path)
    closure = view.by_id(target_id).entry
    assert closure.reason == "incomplete"
    assert closure.declared_limitations == ()
    assert "verdict" not in closure.model_dump()
    assert json.loads(path.read_text().splitlines()[0]) == legacy
    assert any("system entry" in problem.reason for problem in view.problems)


@pytest.mark.parametrize("field,value", [("phase_id", "phase-2"), ("item_id", "1.8")])
def test_reader_reports_and_ignores_amendment_moving_review_item(tmp_path, field, value):
    evidence(tmp_path)
    target = append(
        tmp_path, blocked([{"snapshot": "one", "key": "iam/users", "region": "global"}])
    )
    row = {
        "schema_version": 1,
        "seq": 2,
        "id": "b" * 32,
        "ts": datetime.now(UTC).isoformat(),
        "type": "amendment",
        "target_id": target.id,
        "reason": "old invalid amendment",
        "changes": {field: value},
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }
    with (tmp_path / "logbook.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row) + "\n")
    view = read_logbook(tmp_path)
    assert view.by_id(target.id).entry.phase_id == "1"
    assert view.by_id(target.id).entry.item_id == "1.1"
    assert any(field in problem.reason for problem in view.problems)


def test_amendment_cannot_make_reviewed_item_lose_its_evidence(tmp_path):
    evidence(tmp_path)
    original = append(tmp_path, reviewed())
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(original.id, changes={"citations": []}))


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "f" * 32},
        {"seq": 99},
        {"type": "lead"},
        {"confirmed_by_auditor": False},
    ],
)
def test_amendment_cannot_change_identity_type_or_confirmation(tmp_path, changes):
    original = append(tmp_path, note())
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(original.id, changes=changes))


@pytest.mark.parametrize(
    "field,value", [("ts", "2020-01-01T00:00:00Z"), ("origin", "agent_proposed")]
)
def test_reader_ignores_amendment_to_immutable_metadata(tmp_path, field, value):
    original = append(tmp_path, note())
    row = amendment(original.id, changes={field: value})
    row.update(seq=2, id="a" * 32, ts=datetime.now(UTC).isoformat())
    with (tmp_path / "logbook.jsonl").open("a") as stream:
        stream.write(json.dumps(row) + "\n")
    view = read_logbook(tmp_path)
    assert view.by_id(original.id).entry == original
    assert view.by_id(original.id).amendment_ids == ()
    assert any(problem.line == 2 and "amendment" in problem.reason for problem in view.problems)


def test_empty_amendment_changes_are_refused_by_writer_and_reader(tmp_path):
    original = append(tmp_path, note())
    with pytest.raises(LogbookError):
        append(tmp_path, amendment(original.id, changes={}))
    row = amendment(original.id, changes={})
    row.update(seq=2, id="a" * 32, ts=datetime.now(UTC).isoformat())
    with (tmp_path / "logbook.jsonl").open("a") as stream:
        stream.write(json.dumps(row) + "\n")
    view = read_logbook(tmp_path)
    assert view.by_id(original.id).amendment_ids == ()
    assert any(problem.line == 2 for problem in view.problems)


def test_citation_is_checked_once_after_append_lock_is_acquired(tmp_path, monkeypatch):
    evidence(tmp_path)
    original_check = store.check_citation
    original_flock = store.fcntl.flock
    calls = []
    locked = False

    def track_flock(fd, operation):
        nonlocal locked
        original_flock(fd, operation)
        if operation & store.fcntl.LOCK_EX:
            locked = True

    def counted(project, citation):
        assert locked
        calls.append(citation)
        return original_check(project, citation)

    monkeypatch.setattr(store.fcntl, "flock", track_flock)
    monkeypatch.setattr(store, "check_citation", counted)
    append(tmp_path, reviewed())
    assert len(calls) == 1


def test_append_fails_with_clear_error_when_logbook_lock_deadline_expires(tmp_path, monkeypatch):
    evidence(tmp_path)
    append(tmp_path, note())
    path = tmp_path / "logbook.jsonl"
    held_fd = os.open(path, os.O_RDWR)
    original_flock = store.fcntl.flock
    original_flock(held_fd, store.fcntl.LOCK_EX)
    monkeypatch.setattr(store, "LOCK_TIMEOUT_SECONDS", 0.05, raising=False)

    def no_blocking_wait(fd, operation):
        if operation == store.fcntl.LOCK_EX:
            raise BlockingIOError("blocking lock acquisition is forbidden in this test")
        return original_flock(fd, operation)

    monkeypatch.setattr(store.fcntl, "flock", no_blocking_wait)
    try:
        with pytest.raises(LogbookError, match="timed out waiting for logbook lock"):
            append(tmp_path, note("second"))
    finally:
        original_flock(held_fd, store.fcntl.LOCK_UN)
        os.close(held_fd)


def test_reader_returns_empty_view_when_file_is_missing(tmp_path):
    view = read_logbook(tmp_path)
    assert view.entries == () and view.current == () and view.problems == ()


def test_reader_reports_corrupt_middle_line_and_skips_it(tmp_path):
    append(tmp_path, note("first"))
    path = tmp_path / "logbook.jsonl"
    with path.open("ab") as stream:
        stream.write(b"{broken}\n")
    append(tmp_path, note("last"))
    view = read_logbook(tmp_path)
    assert [entry.text for entry in view.entries] == ["first", "last"]
    assert view.problems[0].line == 2


def test_truncated_last_line_is_separated_before_next_append(tmp_path):
    first = append(tmp_path, note("first"))
    path = tmp_path / "logbook.jsonl"
    with path.open("ab") as stream:
        stream.write(b"{truncated")
    second = append(tmp_path, note("second"))
    view = read_logbook(tmp_path)
    assert view.entries == (first, second)
    assert any(problem.line == 2 for problem in view.problems)


def test_amendment_problem_uses_physical_file_line_number(tmp_path):
    append(tmp_path, note("first"))
    path = tmp_path / "logbook.jsonl"
    amendment_row = {
        "schema_version": 1,
        "seq": 40,
        "id": "a" * 32,
        "ts": datetime.now(UTC).isoformat(),
        "type": "amendment",
        "target_id": "b" * 32,
        "reason": "orphaned record",
        "origin": "auditor",
        "confirmed_by_auditor": True,
        "retracted": True,
    }
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(amendment_row) + "\n")
    problem = read_logbook(tmp_path).problems[0]
    assert problem.line == 2
    assert "target missing" in problem.reason


def test_duplicate_id_problem_uses_physical_line(tmp_path):
    first = append(tmp_path, note())
    path = tmp_path / "logbook.jsonl"
    duplicate = {**first.model_dump(mode="json"), "seq": 40}
    with path.open("a") as stream:
        stream.write("{broken}\n" + json.dumps(duplicate) + "\n")
    view = read_logbook(tmp_path)
    assert any(
        problem.line == 3 and problem.reason == "duplicate entry id" for problem in view.problems
    )


def test_reader_reports_non_increasing_sequence_line(tmp_path):
    first = append(tmp_path, note("first"))
    second = append(tmp_path, note("second"))
    path = tmp_path / "logbook.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[1]["seq"] = first.seq
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
    view = read_logbook(tmp_path)
    assert [entry.seq for entry in view.entries] == [1]
    assert any(problem.line == 2 for problem in view.problems)
    assert second.id not in {entry.id for entry in view.entries}


def test_writer_uses_private_file_and_directory_modes(tmp_path):
    append(tmp_path, note())
    assert stat.S_IMODE((tmp_path / "logbook.jsonl").stat().st_mode) == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700


@pytest.mark.parametrize("field,value", [("seq", 5), ("id", "f" * 32), ("ts", datetime.now(UTC))])
def test_writer_rejects_caller_owned_metadata(tmp_path, field, value):
    with pytest.raises(LogbookError):
        append(tmp_path, {**note(), field: value})


def test_writer_fsync_failure_raises_and_leaves_no_partial_line(tmp_path, monkeypatch):
    def fail_fsync(_fd):
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(os, "fsync", fail_fsync)
    with pytest.raises(LogbookError, match="fsync failure"):
        append(tmp_path, note())
    view = read_logbook(tmp_path)
    assert view.entries == ()
    assert view.problems == ()


def test_two_real_processes_append_without_sequence_gaps(tmp_path):
    with ProcessPoolExecutor(max_workers=2) as pool:
        sequences = sorted(pool.map(_process_append, [tmp_path] * 8))
    assert sequences == list(range(1, 9))
    assert [entry.seq for entry in read_logbook(tmp_path).entries] == list(range(1, 9))


def _process_append(directory):
    return append(directory, note()).seq


def test_symlink_log_refused(tmp_path):
    (tmp_path / "target").write_text("untouched")
    (tmp_path / "logbook.jsonl").symlink_to(tmp_path / "target")
    with pytest.raises(LogbookError):
        append(tmp_path, note())
    assert (tmp_path / "target").read_text() == "untouched"


def test_web_read_served_entry_supports_reference_citation(tmp_path):
    (tmp_path / "references" / "one").mkdir(parents=True)
    (tmp_path / "references" / "one" / "meta.json").write_text("{}")
    entry = append(
        tmp_path,
        {
            "type": "web_read",
            "url": "https://docs.example/start",
            "final_url": "https://docs.example/final",
            "outcome": "served",
            "reason": None,
            "citations": [{"path": "references/one/meta.json"}],
        },
    )
    assert entry.type == "web_read"
    assert entry.url == "https://docs.example/start"
    assert entry.final_url == "https://docs.example/final"
    assert entry.outcome == "served" and entry.reason is None
    assert entry.citations == (ArtefactCitation(path="references/one/meta.json"),)


def test_web_read_refused_entry_has_reason_and_no_citation(tmp_path):
    entry = append(
        tmp_path,
        {
            "type": "web_read",
            "url": "http://docs.example/",
            "final_url": None,
            "outcome": "refused",
            "reason": "Only https URLs are allowed",
            "citations": [],
        },
    )
    assert entry.type == "web_read"
    assert entry.outcome == "refused"
    assert entry.reason == "Only https URLs are allowed"
    assert entry.citations == ()


def test_logbook_with_existing_entries_still_loads_after_web_read(tmp_path):
    old_entry = append(tmp_path, note("legacy"))
    view = read_logbook(tmp_path)
    assert not view.problems
    assert view.by_id(old_entry.id).entry.text == "legacy"


def test_read_citation_text_returns_artefact(tmp_path):
    path = tmp_path / "live/r1/run.json"
    path.parent.mkdir(parents=True)
    path.write_text('{"stdout": "ok"}')
    assert (
        read_citation_text(tmp_path, ArtefactCitation(path="live/r1/run.json"))
        == '{"stdout": "ok"}'
    )


def test_read_citation_text_masks_credentials(tmp_path):
    path = tmp_path / "live/r1/run.json"
    path.parent.mkdir(parents=True)
    path.write_text("AKIAABCDEFGHIJKLMNOP")  # gitleaks:allow
    assert "AKIAABCDEFGHIJKLMNOP" not in read_citation_text(  # gitleaks:allow
        tmp_path, ArtefactCitation(path="live/r1/run.json")
    )


def test_read_citation_text_rejects_symlink(tmp_path):
    outside = tmp_path.parent / "outside.json"
    outside.write_text("outside")
    path = tmp_path / "live/r2/run.json"
    path.parent.mkdir(parents=True)
    path.symlink_to(outside)
    assert read_citation_text(tmp_path, ArtefactCitation(path="live/r2/run.json")).startswith(
        "Unavailable:"
    )


def test_read_citation_text_rejects_root_artefact_path(tmp_path):
    (tmp_path / "secret.txt").write_text("secret")
    citation = ArtefactCitation.model_construct(path="secret.txt")
    assert read_citation_text(tmp_path, citation).startswith("Unavailable:")
