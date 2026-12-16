import json
from datetime import UTC, datetime

import pytest

import drystone.phases.progress as progress
from drystone.core.evidence import save_snapshot
from drystone.logbook.models import ENTRY_ADAPTER, LogbookError
from drystone.logbook.store import CurrentEntry, LogbookView, append, read_logbook
from drystone.phases.loader import get_phase
from drystone.phases.models import Item, Phase
from drystone.phases.progress import (
    PhaseStatus,
    PointState,
    ProgressError,
    close_phase,
    get_point_state,
    phase_status,
    record_finding,
    record_resolution,
    reopen_phase,
    start_phase,
    summarize_phase,
)
from tests.core.test_evidence import make_snapshot


def _phase(items=2):
    return Phase(
        id="phase-1",
        number=1,
        title="Test",
        objective="Test",
        milestone="Test",
        items=tuple(
            Item(
                id=f"1.{i}",
                required=i < items,
                title=f"Item {i}",
                question="Question",
                why_it_matters="Reason",
            )
            for i in range(1, items + 1)
        ),
    )


def _entry(payload, seq, entry_id=None):
    metadata = {"seq": seq, "id": entry_id or f"{seq:032x}", "ts": datetime.now(UTC)}
    if payload.get("type") in {"item_reviewed", "finding"}:
        metadata.update(origin="auditor", confirmed_by_auditor=True)
    return ENTRY_ADAPTER.validate_python({**metadata, **payload})


def _view(*payloads):
    entries = tuple(_entry(payload, i + 1) for i, payload in enumerate(payloads))
    current = tuple(CurrentEntry(entry) for entry in entries)
    return LogbookView(entries, (), current)


def review(item="1.1", resolution="reviewed", **extra):
    return {
        "type": "item_reviewed",
        "phase_id": "phase-1",
        "item_id": item,
        "resolution": resolution,
        "conclusion": "checked" if resolution == "reviewed" else None,
        "reason": None if resolution == "reviewed" else "reason",
        "citations": [],
        **extra,
    }


def phase_event(kind, **extra):
    return {"type": kind, "phase_id": "phase-1", **extra}


def _closed_blocked_phase_project(project):
    project_entry = append(
        project,
        {
            "type": "project_created",
            "name": "Example",
            "account_id": "123456789012",
            "regions": ["us-east-1"],
            "framework": "none",
            "profile": None,
        },
    )
    phase = _phase(items=2)
    started = start_phase(project, phase.id, phases=(phase,)).entry
    blocked_entry = record_resolution(
        project, phase.id, "1.1", "blocked", reason="access unavailable", phases=(phase,)
    )
    closed = close_phase(project, phase.id, phases=(phase,))
    return project_entry, started, blocked_entry, closed


@pytest.mark.parametrize(
    "target_index,changes,retracted",
    [
        (3, {"declared_limitations": ["1.1"]}, False),
        (1, None, True),
        (3, None, True),
        (0, {"name": "Rewritten"}, False),
        (2, {"item_id": "1.8"}, False),
    ],
)
def test_amendment_cannot_bypass_closed_phase_rules(tmp_path, target_index, changes, retracted):
    targets = _closed_blocked_phase_project(tmp_path)
    kwargs = {"retracted": True} if retracted else {"changes": changes}
    with pytest.raises(LogbookError):
        append(
            tmp_path,
            {
                "type": "amendment",
                "target_id": targets[target_index].id,
                "reason": "correction",
                "origin": "auditor",
                "confirmed_by_auditor": True,
                **kwargs,
            },
        )


def test_empty_point_is_pending():
    assert get_point_state(_phase().items[0], _view()).state is PointState.pending


def test_review_resolution_sets_reviewed_state():
    result = get_point_state(_phase().items[0], _view(review()))
    assert result.state is PointState.reviewed and result.entry_id is not None


def test_all_four_treatment_bases_count_towards_phase_progress(tmp_path):
    phase = _phase(items=5)
    start_phase(tmp_path, phase.id, phases=(phase,))
    (tmp_path / "live").mkdir()
    (tmp_path / "live" / "proof.txt").write_text("Account evidence")
    treatments = (
        ("evidence", {"conclusion": "Confirmed", "citations": [{"path": "live/proof.txt"}]}),
        ("auditor_declaration", {"conclusion": "Client confirmed"}),
        ("not_applicable", {"reason": "Out of scope"}),
        ("limitation", {"reason": "Access denied"}),
    )
    for item, (basis, details) in zip(phase.items[:4], treatments, strict=True):
        record_resolution(tmp_path, phase.id, item.id, basis=basis, phases=(phase,), **details)
    view = read_logbook(tmp_path)
    summary = summarize_phase(phase.id, view, tmp_path, phases=(phase,))
    assert (summary.resolved_required, summary.total_required) == (4, 4)
    assert summary.required_open == ()
    assert [result.basis for result in summary.items] == [*(basis for basis, _ in treatments), None]
    assert get_point_state(phase.items[1], view, tmp_path, phases=(phase,)).basis == (
        "auditor_declaration"
    )


def test_latest_review_wins():
    view = _view(review(resolution="blocked"), review(resolution="not_applicable"))
    assert get_point_state(_phase().items[0], view).state is PointState.not_applicable


def test_finding_takes_precedence_over_review():
    finding = {
        "type": "finding",
        "title": "Finding",
        "severity": "low",
        "verification": "verified",
        "affected_resources": [],
        "description": "d",
        "rationale": "r",
        "citations": [],
        "reproduction_steps": [],
        "recommendation": "r",
        "status": "open",
        "phase_id": "phase-1",
        "item_id": "1.1",
        "severity_change_condition": "condition",
    }
    view = _view(review(), finding)
    assert get_point_state(_phase().items[0], view).state is PointState.finding


@pytest.mark.parametrize("invalid_kind", ["retracted", "withdrawn"])
def test_later_review_decides_after_invalid_finding(invalid_kind):
    finding_payload = {
        "type": "finding",
        "title": "Finding",
        "severity": "low",
        "verification": "withdrawn" if invalid_kind == "withdrawn" else "verified",
        "affected_resources": [],
        "description": "d",
        "rationale": "r",
        "citations": [],
        "reproduction_steps": [],
        "recommendation": "r",
        "status": "open",
        "phase_id": "phase-1",
        "item_id": "1.1",
        "severity_change_condition": "condition",
    }
    finding_entry = _entry(finding_payload, 1)
    review_entry = _entry(review(), 2)
    view = LogbookView(
        (finding_entry, review_entry),
        (),
        (
            CurrentEntry(finding_entry, retracted=invalid_kind == "retracted"),
            CurrentEntry(review_entry),
        ),
    )

    result = get_point_state(_phase().items[0], view)
    assert result.state is PointState.reviewed
    assert result.entry_id == review_entry.id


@pytest.mark.parametrize(
    "invalid_kind,expected_reason",
    [
        ("retracted", "deciding claim was retracted"),
        ("withdrawn", "finding verification withdrawn"),
    ],
)
def test_no_valid_finding_remains_revalidate_with_reason(invalid_kind, expected_reason):
    entry = _entry(
        {
            "type": "finding",
            "title": "Finding",
            "severity": "low",
            "verification": "withdrawn" if invalid_kind == "withdrawn" else "verified",
            "affected_resources": [],
            "description": "d",
            "rationale": "r",
            "citations": [],
            "reproduction_steps": [],
            "recommendation": "r",
            "status": "open",
            "phase_id": "phase-1",
            "item_id": "1.1",
            "severity_change_condition": "condition",
        },
        1,
    )
    view = LogbookView((entry,), (), (CurrentEntry(entry, retracted=invalid_kind == "retracted"),))

    result = get_point_state(_phase().items[0], view)
    assert result.state is PointState.revalidate
    assert result.problems[0].reason == expected_reason


def test_retracted_deciding_review_leaves_the_item_pending():
    entry = _entry(review(), 1)
    view = LogbookView((entry,), (), (CurrentEntry(entry, retracted=True),))
    result = get_point_state(_phase().items[0], view)
    assert result.state is PointState.pending
    assert result.entry_id is None
    assert result.problems == ()


def test_missing_citation_changes_state_to_revalidate(tmp_path):
    path = tmp_path / "live" / "proof.txt"
    path.parent.mkdir()
    path.write_text("evidence")
    payload = review(citations=[{"path": "live/proof.txt"}])
    entry = _entry(payload, 1)
    result = get_point_state(
        _phase().items[0], LogbookView((entry,), (), (CurrentEntry(entry),)), tmp_path
    )
    assert result.state is PointState.reviewed
    path.unlink()
    result = get_point_state(
        _phase().items[0], LogbookView((entry,), (), (CurrentEntry(entry),)), tmp_path
    )
    assert result.state is PointState.revalidate


def test_unknown_catalog_entry_is_reported_and_ignored():
    result = get_point_state(_phase().items[0], _view(review(item="1.99")))
    assert result.state is PointState.pending
    assert result.problems


def test_item_not_in_catalog_raises_catalog_error():
    from drystone.phases.models import CatalogError

    unknown = Item(id="1.99", required=True, title="Unknown", question="Q", why_it_matters="Why")
    with pytest.raises(CatalogError):
        get_point_state(unknown, _view(), phases=(_phase(),))


def test_unknown_phase_item_entry_is_reported_and_ignored():
    result = get_point_state(_phase().items[0], _view(review(item="9.9", phase_id="phase-99")))
    assert result.state is PointState.pending
    assert "unknown phase" in result.problems[0].reason


def test_phase_status_tracks_start_close_and_reopen_events():
    assert phase_status("phase-1", _view()) is PhaseStatus.not_started
    started = _view(phase_event("phase_started"))
    assert phase_status("phase-1", started) is PhaseStatus.in_progress
    closed = _view(
        phase_event("phase_started"), phase_event("phase_closed", verdict="partial", reason="done")
    )
    assert phase_status("phase-1", closed) is PhaseStatus.closed
    reopened = _view(
        phase_event("phase_started"),
        phase_event("phase_closed", verdict="partial", reason="done"),
        phase_event("phase_reopened", reason="redo"),
    )
    assert phase_status("phase-1", reopened) is PhaseStatus.in_progress


def _store_phase_start(project, phase_id="phase-1"):
    return append(project, {"type": "phase_started", "phase_id": phase_id})


def _phase_two():
    return Phase(
        id="phase-2",
        number=2,
        title="Second",
        objective="Test",
        milestone="Test",
        items=(
            Item(id="2.1", required=True, title="Required", question="Q", why_it_matters="Why"),
        ),
    )


def _record_every_required(project, phase):
    for item in phase.items:
        if item.required:
            folder = project / "live"
            folder.mkdir(exist_ok=True)
            (folder / f"{item.id}.txt").write_text("evidence")
            record_resolution(
                project,
                phase.id,
                item.id,
                "reviewed",
                conclusion="checked",
                citations=[{"path": f"live/{item.id}.txt"}],
            )


def test_phase_one_can_start(tmp_path):
    assert _store_phase_start(tmp_path).type == "phase_started"


def test_starting_already_in_progress_phase_is_refused(tmp_path):
    _store_phase_start(tmp_path)
    with pytest.raises(ProgressError):
        start_phase(tmp_path, "phase-1")


def test_unavailable_phase_cannot_start(tmp_path):
    with pytest.raises(ValueError):
        start_phase(tmp_path, "phase-2")


def _readable_full(tmp_path):
    save_snapshot(make_snapshot(), tmp_path / "snapshots" / "full")
    append(tmp_path, {"type": "snapshot_collected", "snapshot": "full", "kind": "full"})


def test_later_phase_is_refused_without_full_snapshot(tmp_path):
    with pytest.raises(ProgressError) as error:
        start_phase(tmp_path, "phase-2", phases=(_phase(), _phase_two()))
    assert "phase 2 requires a readable full snapshot" in str(error.value)
    assert "Confirme las regiones" in str(error.value)
    assert "item 1.3" in str(error.value)


@pytest.mark.parametrize("number", [4, 5])
def test_phase_refuses_a_full_snapshot_record_without_readable_evidence(tmp_path, number):
    phase_id = f"phase-{number}"
    start_phase(tmp_path, "phase-1")
    append(tmp_path, {"type": "snapshot_collected", "snapshot": "missing", "kind": "full"})

    with pytest.raises(ProgressError, match=f"phase {number} requires a readable full snapshot"):
        start_phase(tmp_path, phase_id)

    view = read_logbook(tmp_path)
    assert phase_status(phase_id, view) is PhaseStatus.not_started
    assert phase_status("phase-1", view) is PhaseStatus.in_progress


def test_later_phase_can_start_and_work_while_phase_one_is_open(tmp_path):
    first, second = _phase(), _phase_two()
    phases = (first, second)
    start_phase(tmp_path, first.id, phases=phases)
    _readable_full(tmp_path)
    started = start_phase(tmp_path, second.id, phases=phases)
    assert started.earlier_required_open == ((first.id, "1.1"),)

    closure = close_phase(tmp_path, first.id, phases=phases)
    assert closure.declared_limitations == ("1.1",)
    assert phase_status(second.id, read_logbook(tmp_path), phases=phases) is PhaseStatus.in_progress
    review = record_resolution(
        tmp_path,
        second.id,
        "2.1",
        basis="auditor_declaration",
        conclusion="Confirmed",
        phases=phases,
    )
    assert review.phase_id == second.id
    assert summarize_phase(second.id, read_logbook(tmp_path), phases=phases).required_open == ()


def test_recording_resolution_on_closed_phase_is_refused(tmp_path):
    phase = _phase(items=1)
    _store_phase_start(tmp_path)
    folder = tmp_path / "live"
    folder.mkdir()
    (folder / "proof.txt").write_text("evidence")
    record_resolution(
        tmp_path,
        phase.id,
        "1.1",
        "reviewed",
        conclusion="done",
        citations=[{"path": "live/proof.txt"}],
        phases=(phase,),
    )
    close_phase(tmp_path, phase.id, phases=(phase,))
    with pytest.raises(ProgressError):
        record_resolution(tmp_path, phase.id, "1.1", "blocked", reason="again", phases=(phase,))


def test_recording_resolution_requires_in_progress_phase(tmp_path):
    with pytest.raises(ProgressError):
        record_resolution(tmp_path, "phase-1", "1.1", "blocked", reason="wait")


def test_record_finding_writes_finding_entry(tmp_path):
    phase = _phase()
    _store_phase_start(tmp_path)
    folder = tmp_path / "live"
    folder.mkdir()
    (folder / "proof.txt").write_text("evidence")
    finding = {
        "title": "Finding",
        "severity": "low",
        "verification": "verified",
        "affected_resources": ["resource"],
        "description": "description",
        "rationale": "reason",
        "citations": [{"path": "live/proof.txt"}],
        "reproduction_steps": ["inspect"],
        "recommendation": "fix",
        "status": "open",
        "severity_change_condition": "condition",
    }
    entry = record_finding(tmp_path, phase.id, "1.1", finding, phases=(phase,))
    assert entry.type == "finding"
    assert entry.origin == "auditor"
    proposed = record_finding(
        tmp_path, phase.id, "1.1", finding, origin="agent_proposed", phases=(phase,)
    )
    assert proposed.origin == "agent_proposed"


def test_recording_resolution_can_be_agent_proposed(tmp_path):
    phase = _phase()
    _store_phase_start(tmp_path)
    entry = record_resolution(
        tmp_path,
        phase.id,
        "1.1",
        "blocked",
        reason="access unavailable",
        origin="agent_proposed",
        phases=(phase,),
    )
    assert entry.origin == "agent_proposed"


def test_recording_unknown_item_is_refused(tmp_path):
    _store_phase_start(tmp_path)
    with pytest.raises(ProgressError):
        record_resolution(tmp_path, "phase-1", "1.99", "blocked", reason="wait")


def test_close_records_exact_open_required_ids_without_treating_items(tmp_path):
    phase = get_phase("phase-1")
    _store_phase_start(tmp_path)
    _record_every_required_except_one(tmp_path, phase, "1.7")
    before = read_logbook(tmp_path).entries
    closed = close_phase(tmp_path, phase.id, undecided_proposals=("H-1", "H-3"))
    assert closed.declared_limitations == ("1.7",)
    assert closed.undecided_proposals == ("H-1", "H-3")
    view = read_logbook(tmp_path)
    assert view.entries == (*before, closed)
    assert summarize_phase(phase.id, view, tmp_path).required_open == ("1.7",)
    assert "verdict" not in json.loads((tmp_path / "logbook.jsonl").read_text().splitlines()[-1])


def _record_every_required_except_one(project, phase, omitted):
    for item in phase.items:
        if item.required and item.id != omitted:
            folder = project / "live"
            folder.mkdir(exist_ok=True)
            (folder / f"{item.id}.txt").write_text("evidence")
            record_resolution(
                project,
                phase.id,
                item.id,
                "reviewed",
                conclusion="checked",
                citations=[{"path": f"live/{item.id}.txt"}],
            )


def test_optional_pending_does_not_prevent_closing(tmp_path):
    phase = get_phase("phase-1")
    _store_phase_start(tmp_path)
    _record_every_required(tmp_path, phase)
    closed = close_phase(tmp_path, phase.id)
    assert closed.type == "phase_closed"
    assert closed.untreated_optional == ("1.8", "1.9")
    assert closed.declared_limitations == ()


def test_explicit_limitation_does_not_count_as_untreated_at_close(tmp_path):
    phase = _phase(items=3)
    _store_phase_start(tmp_path)
    folder = tmp_path / "live"
    folder.mkdir()
    (folder / "proof.txt").write_text("evidence")
    record_resolution(tmp_path, phase.id, "1.1", "blocked", reason="denied")
    record_resolution(
        tmp_path,
        phase.id,
        "1.2",
        "reviewed",
        conclusion="done",
        citations=[{"path": "live/proof.txt"}],
    )
    closed = close_phase(tmp_path, phase.id, phases=(phase,))
    assert closed.type == "phase_closed"
    assert closed.declared_limitations == ()


def test_starting_later_phase_identifies_revalidate_open_items(tmp_path):
    phase1 = _phase(items=2)
    phase2 = _phase_two()
    _store_phase_start(tmp_path)
    folder = tmp_path / "live"
    folder.mkdir()
    proof = folder / "proof.txt"
    proof.write_text("evidence")
    record_resolution(
        tmp_path,
        phase1.id,
        "1.1",
        "reviewed",
        conclusion="checked",
        citations=[{"path": "live/proof.txt"}],
        phases=(phase1, phase2),
    )
    close_phase(tmp_path, phase1.id, phases=(phase1, phase2))
    proof.unlink()
    _readable_full(tmp_path)
    result = start_phase(tmp_path, phase2.id, phases=(phase1, phase2))
    assert result.earlier_required_open == ((phase1.id, "1.1"),)


def test_starting_later_phase_returns_prior_blocked_item_warning(tmp_path):
    phase1 = _phase(items=2)
    phase2 = _phase_two()
    _store_phase_start(tmp_path)
    record_resolution(
        tmp_path, phase1.id, "1.1", "blocked", reason="access denied", phases=(phase1, phase2)
    )
    close_phase(tmp_path, phase1.id, phases=(phase1, phase2))
    _readable_full(tmp_path)
    result = start_phase(tmp_path, phase2.id, phases=(phase1, phase2))
    assert result.earlier_required_open == ()
    assert result.earlier_required_blocked == ((phase1.id, "1.1"),)


def test_close_needs_no_auditor_supplied_reason(tmp_path):
    _store_phase_start(tmp_path)
    closed = close_phase(tmp_path, "phase-1")
    assert closed.type == "phase_closed"
    assert closed.declared_limitations


def test_closed_phase_can_reopen_then_close_again(tmp_path):
    phase = get_phase("phase-1")
    _store_phase_start(tmp_path)
    _record_every_required(tmp_path, phase)
    close_phase(tmp_path, phase.id)
    reopen_phase(tmp_path, phase.id, reason="new evidence")
    assert phase_status(phase.id, read_logbook(tmp_path)) is PhaseStatus.in_progress
    assert close_phase(tmp_path, phase.id).type == "phase_closed"


def test_closing_twice_is_refused(tmp_path):
    phase = get_phase("phase-1")
    _store_phase_start(tmp_path)
    _record_every_required(tmp_path, phase)
    close_phase(tmp_path, phase.id)
    with pytest.raises(ProgressError):
        close_phase(tmp_path, phase.id)


def test_start_guard_sees_phase_started_while_waiting_for_lock(tmp_path, monkeypatch):
    original = progress.append

    def competing_start(project, payload, **kwargs):
        original(project, {"type": "phase_started", "phase_id": "phase-1"})
        return original(project, payload, **kwargs)

    monkeypatch.setattr(progress, "append", competing_start)
    with pytest.raises(ProgressError):
        start_phase(tmp_path, "phase-1", phases=(_phase(),))
    assert [entry.type for entry in read_logbook(tmp_path).entries] == ["phase_started"]


def test_close_guard_sees_phase_closed_while_waiting_for_lock(tmp_path, monkeypatch):
    phase = _phase(items=1)
    _store_phase_start(tmp_path)
    original = progress.append

    def competing_close(project, payload, **kwargs):
        original(
            project,
            {"type": "phase_closed", "phase_id": phase.id, "verdict": "partial", "reason": "first"},
        )
        return original(project, payload, **kwargs)

    monkeypatch.setattr(progress, "append", competing_close)
    with pytest.raises(ProgressError):
        close_phase(tmp_path, phase.id, phases=(phase,))
    assert [entry.type for entry in read_logbook(tmp_path).entries].count("phase_closed") == 1


def test_resolution_guard_sees_phase_closed_while_waiting_for_lock(tmp_path, monkeypatch):
    phase = _phase(items=2)
    _store_phase_start(tmp_path)
    original = progress.append

    def competing_close(project, payload, **kwargs):
        original(
            project,
            {"type": "phase_closed", "phase_id": phase.id, "verdict": "partial", "reason": "first"},
        )
        return original(project, payload, **kwargs)

    monkeypatch.setattr(progress, "append", competing_close)
    with pytest.raises(ProgressError):
        record_resolution(tmp_path, phase.id, "1.1", "blocked", reason="late", phases=(phase,))
    assert [entry.type for entry in read_logbook(tmp_path).entries] == [
        "phase_started",
        "phase_closed",
    ]


def test_reviewed_item_revalidates_when_snapshot_is_no_longer_collected(tmp_path):
    path = tmp_path / "snapshots" / "one" / "evidence" / "iam" / "users" / "global.json"
    path.parent.mkdir(parents=True)

    def snapshot(status):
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

    snapshot("collected")
    phase = _phase(items=2)
    _store_phase_start(tmp_path)
    entry = record_resolution(
        tmp_path,
        phase.id,
        "1.1",
        "reviewed",
        conclusion="checked",
        citations=[{"snapshot": "one", "key": "iam/users", "region": "global"}],
        phases=(phase,),
    )
    assert (
        get_point_state(phase.items[0], read_logbook(tmp_path), tmp_path, phases=(phase,)).state
        is PointState.reviewed
    )
    snapshot("access_denied")
    result = get_point_state(phase.items[0], read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert result.entry_id == entry.id
    assert result.state is PointState.revalidate


def test_summary_counts_required_resolution_and_open_items():
    phase = _phase(items=3)
    view = _view(review("1.1"), review("1.2", "blocked"))
    summary = summarize_phase(phase.id, view, phases=(phase,))
    assert (summary.resolved_required, summary.total_required) == (2, 2)
    assert summary.required_blocked == ("1.2",)
    assert summary.required_open == ()
    assert summary.optional_not_reviewed == ("1.3",)


def test_conditional_requiredness_after_dependency_closes():
    from drystone.phases.models import Item

    phase = _phase(items=1).model_copy(
        update={
            "items": (
                Item(
                    id="1.1",
                    required=False,
                    required_when_phase_closed="phase-2",
                    title="Conditional",
                    question="Question",
                    why_it_matters="Reason",
                ),
            )
        }
    )
    dependency = phase.model_copy(update={"id": "phase-2", "number": 2, "items": ()})
    phases = (phase, dependency)
    assert summarize_phase(phase.id, _view(), phases=phases).required_open == ()
    closed = _view(
        {"type": "phase_started", "phase_id": "phase-2"},
        {"type": "phase_closed", "phase_id": "phase-2", "verdict": "partial", "reason": "done"},
    )
    assert summarize_phase(phase.id, closed, phases=phases).required_open == ("1.1",)


def test_catalog_item_9_10_is_required_only_after_phase_eight_closes():
    phase = get_phase("phase-9")
    before = summarize_phase(phase.id, _view())
    assert "9.10" not in before.required_open
    assert "9.10" in before.optional_not_reviewed
    after = summarize_phase(
        phase.id,
        _view(
            {"type": "phase_started", "phase_id": "phase-8"},
            {"type": "phase_closed", "phase_id": "phase-8", "verdict": "partial", "reason": "done"},
        ),
    )
    assert "9.10" in after.required_open
    assert "9.10" not in after.optional_not_reviewed
