from datetime import UTC, datetime
from shutil import rmtree

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from drystone.logbook.models import ENTRY_ADAPTER
from drystone.logbook.store import CurrentEntry, LogbookView
from drystone.phases.models import Item, Phase
from drystone.phases.progress import PointState, get_point_state, summarize_phase

PHASE = Phase(
    id="phase-1",
    number=1,
    title="Synthetic",
    objective="test",
    milestone="test",
    items=tuple(
        Item(id=f"1.{n}", required=n <= 3, title=f"Item {n}", question="Q", why_it_matters="Why")
        for n in range(1, 5)
    ),
)


@st.composite
def event_sequences(draw):
    return draw(
        st.lists(
            st.tuples(
                st.integers(1, 4),
                st.sampled_from(
                    [
                        "reviewed",
                        "auditor_declaration",
                        "not_applicable",
                        "blocked",
                        "finding",
                        "retract",
                        "remove",
                    ]
                ),
            ),
            min_size=0,
            max_size=20,
        )
    )


def make_entry(seq, item_id, kind):
    base = {
        "seq": seq,
        "id": f"{seq:032x}",
        "ts": datetime.now(UTC),
        "phase_id": "phase-1",
        "item_id": item_id,
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }
    if kind == "finding":
        base.update(
            type="finding",
            title="Finding",
            severity="low",
            verification="verified",
            affected_resources=[],
            description="d",
            rationale="r",
            citations=[],
            reproduction_steps=[],
            recommendation="r",
            status="open",
            severity_change_condition="condition",
        )
    elif kind == "auditor_declaration":
        base.update(type="item_reviewed", basis=kind, conclusion="Client statement")
    else:
        resolution = kind
        base.update(
            type="item_reviewed",
            resolution=resolution,
            conclusion="checked" if resolution == "reviewed" else None,
            reason="reason" if resolution != "reviewed" else None,
            citations=[{"path": f"live/proof-{seq}.txt"}],
        )
    if kind == "finding":
        base["citations"] = [{"path": f"live/proof-{seq}.txt"}]
    return ENTRY_ADAPTER.validate_python(base)


@given(events=event_sequences())
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_state_matches_independent_last_review_finding_retraction_model(events, tmp_path):
    evidence_dir = tmp_path / "live"
    if evidence_dir.exists():
        rmtree(evidence_dir)
    evidence_dir.mkdir(parents=True)
    entries = []
    current_by_id = {}
    item_latest = {}
    latest_file = {}
    for seq, (number, kind) in enumerate(events, 1):
        item_id = f"1.{number}"
        if kind == "remove":
            evidence_path = latest_file.get(item_id)
            if evidence_path is not None:
                (tmp_path / evidence_path).unlink(missing_ok=True)
        elif kind == "retract":
            if item_id in item_latest:
                old = current_by_id[item_latest[item_id]]
                current_by_id[item_latest[item_id]] = CurrentEntry(old.entry, True)
        else:
            entry = make_entry(seq, item_id, kind)
            latest_file.pop(item_id, None)
            if kind != "auditor_declaration":
                proof = evidence_dir / f"proof-{seq}.txt"
                proof.write_text("proof")
                latest_file[item_id] = f"live/{proof.name}"
            entries.append(entry)
            current_by_id[entry.id] = CurrentEntry(entry)
            item_latest[item_id] = entry.id
    view = LogbookView(tuple(entries), (), tuple(current_by_id.values()))
    first = [get_point_state(item, view, tmp_path, phases=(PHASE,)) for item in PHASE.items]
    second = [get_point_state(item, view, tmp_path, phases=(PHASE,)) for item in PHASE.items]
    assert first == second
    for item, result in zip(PHASE.items, first, strict=False):
        # Undone reviews no longer count; retracted or withdrawn findings still do.
        all_current = [
            e
            for e in entries
            if e.item_id == item.id
            and e.id in current_by_id
            and (e.type == "finding" or not current_by_id[e.id].retracted)
        ]
        candidates = [
            e
            for e in all_current
            if not current_by_id[e.id].retracted
            and not (e.type == "finding" and e.verification == "withdrawn")
        ]
        if candidates:
            deciding = max(candidates, key=lambda e: e.seq)
            if deciding.type == "finding":
                expected = PointState.finding
            else:
                expected = {
                    "reviewed": PointState.reviewed,
                    "blocked": PointState.blocked,
                    "not_applicable": PointState.not_applicable,
                }[deciding.resolution]
        elif all_current:
            deciding = None
            expected = PointState.revalidate
        else:
            deciding = None
            expected = PointState.pending
        expected_basis = None
        if deciding is not None:
            source = events[deciding.seq - 1][1]
            if (
                source != "auditor_declaration"
                and not (tmp_path / "live" / f"proof-{deciding.seq}.txt").exists()
            ):
                expected = PointState.revalidate
            else:
                expected_basis = {
                    "finding": "evidence",
                    "reviewed": "evidence",
                    "auditor_declaration": "auditor_declaration",
                    "not_applicable": "not_applicable",
                    "blocked": "limitation",
                }[source]
        assert result.state is expected
        assert result.basis == expected_basis
    summary = summarize_phase(PHASE.id, view, tmp_path, phases=(PHASE,))
    untreated = {PointState.pending, PointState.revalidate}
    required, optional = [], []
    for item, result in zip(PHASE.items, first, strict=True):
        if result.state in untreated:
            (required if item.required else optional).append(item.id)
    assert summary.required_open == tuple(required)
    assert summary.optional_not_reviewed == tuple(optional)
