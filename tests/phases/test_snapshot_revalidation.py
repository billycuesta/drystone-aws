import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from mcp.types import ElicitResult

from drystone.collect.base import CollectionContext, Collector
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.logbook.store import append, read_logbook
from drystone.mcp.findings import propose_finding
from drystone.mcp.server import build_server
from drystone.phases.models import Item, Phase
from drystone.phases.progress import (
    PhaseStatus,
    PointState,
    close_phase,
    get_point_state,
    phase_status,
    record_finding,
    record_resolution,
    reopen_phase,
    start_phase,
    summarize_phase,
)
from drystone.project.revalidation import apply_new_snapshot, snapshot_impact
from drystone.project.snapshots import current_snapshot, take_snapshot
from drystone.project.store import create_project, save_language
from tests.facts.test_tables import NOW
from tests.mcp.test_confirm import call_text
from tests.mcp.test_predefined_findings import (
    AUTH,
    DEVICES,
    DIRECT,
    INACTIVITY,
    KEY_USE,
    MFA,
    PASSWORD_POLICY,
    REPORT,
    ROTATION,
    authorization,
    console,
    days_ago,
    identity_user,
    policy,
)
from tests.mcp.test_reading import call_server_tool
from tests.project.test_project_store import make_project


class MutableCollector(Collector):
    service = "demo"
    scope = "regional"
    produces = {"demo/items": ("demo:ListItems",)}

    def __init__(self, data):
        self.data = data

    def collect(self, ctx):
        return [
            EvidenceEntry(
                key="demo/items",
                region=region,
                status=CollectionStatus.collected,
                data=self.data,
                api_calls=("demo:ListItems",),
                collected_at=ctx.clock(),
            )
            for region in ctx.regions
        ]


def _phase(*, optional=False):
    return Phase(
        id="phase-1",
        number=1,
        title="Test phase",
        objective="Test snapshot revalidation",
        milestone="Evidence changes are reviewed",
        items=(
            Item(
                id="1.1",
                required=not optional,
                title="Test item",
                question="Is the resource secure?",
                why_it_matters="The resource can expose customer data.",
            ),
        ),
    )


def _context():
    return CollectionContext(
        session=object(),
        account_id="123456789012",
        regions=("us-east-1",),
        clock=lambda: datetime.now(UTC),
    )


def _take(project, data):
    result = take_snapshot(project, _context(), collectors=(MutableCollector(data),))
    return result.name


def _review(project, phase, snapshot_name):
    start_phase(project, phase.id, phases=(phase,))
    return record_resolution(
        project,
        phase.id,
        phase.items[0].id,
        "reviewed",
        conclusion="Checked the resource.",
        citations=[{"snapshot": snapshot_name, "key": "demo/items", "region": "us-east-1"}],
        phases=(phase,),
    )


def test_changed_snapshot_entry_revalidates_a_reviewed_point(tmp_path):
    phase = _phase()
    old_name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old_name)
    _take(tmp_path, [{"id": "two"}])

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=current_snapshot(tmp_path),
    )

    assert result.state is PointState.revalidate


def test_later_snapshot_leaves_an_undone_review_pending(tmp_path):
    phase = _phase()
    original = _take(tmp_path, [{"id": "one"}])
    review = _review(tmp_path, phase, original)
    undo = append(
        tmp_path,
        {
            "type": "amendment",
            "target_id": review.id,
            "reason": "Undo the treatment",
            "retracted": True,
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    close_phase(tmp_path, phase.id, phases=(phase,))
    _take(tmp_path, [{"id": "two"}])

    view = read_logbook(tmp_path)
    summary = summarize_phase(phase.id, view, tmp_path, phases=(phase,))
    assert summary.status is PhaseStatus.closed
    assert summary.items[0].state is PointState.pending
    assert summary.required_open == (phase.items[0].id,)
    assert review in view.entries and undo in view.entries
    applied = apply_new_snapshot(tmp_path, phases=(phase,))
    assert applied.affected == ()
    assert applied.marked_phases == ()


def test_unchanged_snapshot_entry_keeps_reviewed_state(tmp_path):
    phase = _phase()
    old_name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old_name)
    _take(tmp_path, [{"id": "one"}])

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=current_snapshot(tmp_path),
    )

    assert result.state is PointState.reviewed


def test_current_complement_citation_is_not_revalidated(tmp_path):
    phase = _phase()
    full = take_snapshot(tmp_path, _context(), collectors=(MutableCollector([{"id": "one"}]),))
    complement = take_snapshot(
        tmp_path,
        _context(),
        collectors=(MutableCollector([{"id": "two"}]),),
        kind="complement",
        parent=full.name,
    )
    _review(tmp_path, phase, complement.name)

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=current_snapshot(tmp_path),
    )

    assert result.state is PointState.reviewed


def test_removed_entry_in_precomputed_current_view_revalidates(tmp_path):
    from drystone.project.snapshots import SnapshotView

    phase = _phase()
    old_name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old_name)

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=SnapshotView({}, {"current-full"}),
    )

    assert result.state is PointState.revalidate


def test_non_collected_current_entry_revalidates_a_collected_citation(tmp_path):
    class FailingCollector(Collector):
        service = "demo"
        scope = "regional"
        produces = {"demo/items": ("demo:ListItems",)}

        def collect(self, ctx):
            raise RuntimeError("access denied")

    phase = _phase()
    old_name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old_name)
    take_snapshot(tmp_path, _context(), collectors=(FailingCollector(),))

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=current_snapshot(tmp_path),
    )

    assert result.state is PointState.revalidate


def test_precomputed_snapshot_view_is_used_without_rebuilding(tmp_path, monkeypatch):
    from drystone.project import snapshots

    phase = _phase()
    name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, name)
    precomputed = current_snapshot(tmp_path)
    monkeypatch.setattr(snapshots, "current_snapshot", lambda *_: pytest.fail("rebuilt view"))

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=precomputed,
    )

    assert result.state is PointState.reviewed


def test_current_snapshot_citation_is_not_revalidated(tmp_path):
    phase = _phase()
    name = _take(tmp_path, [{"id": "current"}])
    _review(tmp_path, phase, name)

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=current_snapshot(tmp_path),
    )

    assert result.state is PointState.reviewed


def test_live_citation_is_not_compared_to_current_snapshot(tmp_path):
    phase = _phase()
    old_name = _take(tmp_path, [{"id": "one"}])
    start_phase(tmp_path, phase.id, phases=(phase,))
    live = tmp_path / "live" / "evidence.txt"
    live.parent.mkdir()
    live.write_text("point-in-time evidence")
    record_resolution(
        tmp_path,
        phase.id,
        phase.items[0].id,
        "reviewed",
        conclusion="Checked live evidence.",
        citations=[{"path": "live/evidence.txt"}],
        phases=(phase,),
    )
    _take(tmp_path, [{"id": "changed"}])

    result = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=current_snapshot(tmp_path),
    )

    assert old_name
    assert result.state is PointState.reviewed


def test_snapshot_impact_counts_points_and_phases_with_snapshot_citations(tmp_path):
    phase = _phase()
    name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, name)

    impact = snapshot_impact(tmp_path, phases=(phase,))

    assert impact.point_count == 1
    assert impact.phase_count == 1
    assert impact.point_ids == (("phase-1", "1.1"),)


def test_changed_required_point_marks_closed_phase_without_reopening(tmp_path):
    phase = _phase()
    old_name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old_name)
    close_phase(tmp_path, phase.id, phases=(phase,))
    newer = _take(tmp_path, [{"id": "two"}])
    before = read_logbook(tmp_path)

    applied = apply_new_snapshot(tmp_path, phases=(phase,))
    second = apply_new_snapshot(tmp_path, phases=(phase,))

    assert [(item.phase_id, item.item_id) for item in applied.affected] == [("phase-1", "1.1")]
    assert "demo/items" in "; ".join(applied.affected[0].change)
    view = read_logbook(tmp_path)
    assert phase_status(phase.id, view, phases=(phase,)) is PhaseStatus.closed
    assert view.entries == before.entries
    assert not any(entry.type == "phase_reopened" for entry in view.entries)
    assert applied.snapshot == newer
    assert applied.marked_phases == ("phase-1",)
    assert second == applied
    assert summarize_phase(phase.id, before, tmp_path, phases=(phase,)).later_evidence


def test_changed_snapshot_marks_all_citing_findings_without_rewriting(tmp_path):
    phase = _phase()
    name = _take(tmp_path, [{"id": "original"}])
    start_phase(tmp_path, phase.id, phases=(phase,))
    citations = [{"snapshot": name, "key": "demo/items", "region": "us-east-1"}]
    finding = {"title": "Observation", "severity": "medium", "description": "Details"}
    scope = {"phase_id": phase.id, "item_id": "1.1"}
    proposed = propose_finding(tmp_path, **scope, **finding, citations=citations)
    accepted = propose_finding(tmp_path, **scope, **finding, citations=citations)
    record_finding(
        tmp_path,
        phase.id,
        "1.1",
        {
            **finding,
            "finding_id": accepted,
            "verification": "verified",
            "citations": citations,
            "affected_resources": (),
            "rationale": "",
            "reproduction_steps": (),
            "recommendation": "",
            "status": "open",
            "severity_change_condition": "",
        },
        origin="auditor",
        phases=(phase,),
    )
    only_declaration = propose_finding(tmp_path, **scope, **finding, citations=citations)
    record_finding(
        tmp_path,
        phase.id,
        "1.1",
        {
            **finding,
            "finding_id": only_declaration,
            "basis": "auditor_declaration",
            "statement": "I observed this",
            "verification": "verified",
            "citations": (),
            "affected_resources": (),
            "rationale": "",
            "reproduction_steps": (),
            "recommendation": "",
            "status": "open",
            "severity_change_condition": "",
        },
        origin="auditor",
        phases=(phase,),
    )
    discarded = propose_finding(tmp_path, **scope, **finding, citations=citations)
    append(
        tmp_path,
        {
            "type": "finding_discarded",
            "finding_id": discarded,
            "source_turn_id": "discard-turn",
            "reason": "Duplicate",
        },
    )
    _take(tmp_path, [{"id": "original"}])
    assert not apply_new_snapshot(tmp_path, phases=(phase,)).marked_findings
    changed = _take(tmp_path, [{"id": "changed"}])
    before = read_logbook(tmp_path).entries
    result = apply_new_snapshot(tmp_path, phases=(phase,))
    assert result.marked_findings == (proposed, accepted)
    assert result.snapshot == changed
    after = read_logbook(tmp_path)
    assert after.entries[: len(before)] == before
    assert {
        finding_id for finding_id, state in after.findings().items() if state.needs_revalidation
    } == {proposed, accepted}
    assert after.findings()[accepted].accepted.title == "Observation"
    assert apply_new_snapshot(tmp_path, phases=(phase,)).marked_findings == (proposed, accepted)
    assert read_logbook(tmp_path) == after
    _take(tmp_path, [{"id": "original"}])
    apply_new_snapshot(tmp_path, phases=(phase,))
    assert read_logbook(tmp_path).findings()[accepted].needs_revalidation


@pytest.mark.parametrize("basis", ["evidence", "auditor_declaration"])
@pytest.mark.parametrize("language", ["en", "es"])
def test_predefined_policy_revalidation_preserves_ordinary_citation_comparison(
    tmp_path, basis, language
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)

    class PolicyCollector(MutableCollector):
        service = "iam"
        scope = "global"
        produces = {PASSWORD_POLICY: ("iam:GetAccountPasswordPolicy",)}

        def collect(self, ctx):
            return [
                EvidenceEntry(
                    key=PASSWORD_POLICY,
                    region="global",
                    status=CollectionStatus.collected,
                    data=self.data,
                    api_calls=self.produces[PASSWORD_POLICY],
                    collected_at=ctx.clock(),
                )
            ]

    def take(**values):
        collectors = (PolicyCollector(policy(**values)),)
        full = take_snapshot(directory, _context(), collectors=collectors)
        return {"snapshot": full.name, "key": PASSWORD_POLICY, "region": "global"}

    original = take(MinimumPasswordLength=12)
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-4")
    ordinary = propose_finding(
        directory,
        phase_id="phase-4",
        item_id="4.5",
        title="Password expiry",
        description="Auditor will review password expiry.",
        severity="low",
        citations=[original],
    )
    assert ordinary == "H-2"

    async def accept(ctx, params):
        return ElicitResult(action="accept", content={})

    acceptance = {"finding_id": "H-1", "basis": basis}
    if basis == "auditor_declaration":
        acceptance["statement"] = "Auditor confirms the observed weakness."
    assert "H-1 accepted" in call_text(server, "finding_accept", acceptance, callback=accept)
    take(MinimumPasswordLength=12, ExpirePasswords=True, MaxPasswordAge=120)
    assert apply_new_snapshot(directory).marked_findings == (ordinary,)
    changed = take(MinimumPasswordLength=12, RequireSymbols=False)
    assert apply_new_snapshot(directory).marked_findings == ("H-1", ordinary)
    log = read_logbook(directory)
    marks = {row.entry.finding_id: row.entry for row in log.by_type("finding_to_revalidate")}
    english = "iam/password_policy in global: affected requirements changed"
    spanish = "iam/password_policy en global: han cambiado los requisitos afectados"
    assert marks["H-1"].snapshot == changed["snapshot"]
    assert marks["H-1"].changes == (spanish if language == "es" else english,)
    assert marks[ordinary].changes == ("iam/password_policy in global: data changed",)
    revalidation = (
        {"citations": [changed]}
        if basis == "evidence"
        else {"statement": "Auditor confirms the current issues."}
    )
    append(
        directory,
        {
            "type": "finding_revalidated",
            "finding_id": "H-1",
            "basis": basis,
            "source_turn_id": "auditor-revalidation",
            **revalidation,
        },
    )
    take(MinimumPasswordLength=12, RequireSymbols=False)
    assert apply_new_snapshot(directory).marked_findings == (ordinary,)
    save_language(project.slug, "en" if language == "es" else "es", base=tmp_path)
    restored = take(MinimumPasswordLength=12)
    assert apply_new_snapshot(directory).marked_findings == ("H-1",)
    updated = read_logbook(directory)
    current = updated.findings()["H-1"]
    assert current.snapshot_mark.snapshot == restored["snapshot"]
    assert current.snapshot_mark.changes == (english if language == "es" else spanish,)
    assert updated.by_id(marks["H-1"].id).entry == marks["H-1"]
    assert current.proposal == log.findings()["H-1"].proposal
    assert current.accepted == log.findings()["H-1"].accepted


def _take_iam(directory, **evidence):
    class SavedIAM(Collector):
        service = "iam"
        scope = "global"
        produces = dict.fromkeys(evidence, ("iam:GetAccountAuthorizationDetails",))

        def collect(self, ctx):
            for key, data in evidence.items():
                yield EvidenceEntry(
                    key=key,
                    region="global",
                    status=CollectionStatus.collected,
                    data=data,
                    api_calls=self.produces[key],
                    collected_at=ctx.clock(),
                )

    return take_snapshot(
        directory, replace(_context(), clock=lambda: NOW), collectors=(SavedIAM(),)
    )


def _saved_caller(directory, name):
    path = f"live/{name}/run.json"
    target = directory / path
    target.parent.mkdir(parents=True)
    result = {"command": "aws sts get-caller-identity", "outcome": "success", "exit_code": 0}
    output = {"Account": "123456789012", "Arn": identity_user(name)["Arn"]}
    artefact = {**result, "account_id": "123456789012", "truncated": False}
    target.write_text(json.dumps({**artefact, "stdout": json.dumps(output)}))
    append(directory, {"type": "live_read", "citations": [{"path": path}], **result})
    return path


def test_inactivity_revalidation_resolves_historical_and_current_caller_separately(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    _saved_caller(directory, "previous-auditor")
    auth = authorization(identity_user("previous-auditor"), identity_user("new-auditor"))
    previous = console("previous-auditor", mfa_active="true", password_last_used=days_ago(1))
    inactive = console("new-auditor", mfa_active="true")
    data = {AUTH: auth, REPORT: [previous, inactive]}
    _take_iam(directory, **data)
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-4")
    [before] = read_logbook(directory).findings().values()
    assert before.proposal.category == INACTIVITY
    assert "new-auditor" in before.proposal.description
    assert "previous-auditor" not in before.proposal.description
    assert any(
        getattr(cite, "path", None) == "live/previous-auditor/run.json"
        for cite in before.proposal.citations
    )

    _saved_caller(directory, "new-auditor")
    later = _take_iam(directory, **data)
    assert apply_new_snapshot(directory).marked_findings == ("H-1",)
    [after] = read_logbook(directory).findings().values()
    assert after.proposal == before.proposal and after.undecided
    assert after.snapshot_mark.snapshot == later.name


@pytest.mark.parametrize("change", ["clean", "addition"])
def test_remaining_findings_revalidate_only_known_changes_and_keep_decisions(tmp_path, change):
    project = make_project(language="es")
    directory = create_project(project, base=tmp_path)
    _saved_caller(directory, "auditor")
    affected = console(
        "operator", access_key_1_active="true", access_key_1_last_rotated=days_ago(180)
    )
    attached = identity_user("operator", UserPolicyList=[{"PolicyName": "LocalPolicy"}])
    data = {REPORT: [affected], AUTH: authorization(attached)}
    _take_iam(directory, **data)
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-4")
    baseline = read_logbook(directory).findings()
    ids = {state.proposal.category: finding_id for finding_id, state in baseline.items()}
    assert set(ids) == {MFA, INACTIVITY, ROTATION, DIRECT}
    append(
        directory,
        {
            "type": "finding_discarded",
            "finding_id": ids[ROTATION],
            "source_turn_id": "test",
            "reason": "Auditor discarded this proposal.",
        },
    )

    async def accept(ctx, params):
        return ElicitResult(action="accept", content={})

    accepted_id = ids[MFA]
    assert f"{accepted_id} accepted" in call_text(
        server, "finding_accept", {"finding_id": accepted_id, "basis": "evidence"}, callback=accept
    )
    _take_iam(directory, **data)
    assert apply_new_snapshot(directory).marked_findings == ()
    _take_iam(
        directory,
        **{
            REPORT: [
                {
                    **affected,
                    "mfa_active": None,
                    "password_last_used": None,
                    "access_key_1_active": None,
                }
            ],
            AUTH: authorization(identity_user("operator", AttachedManagedPolicies=None)),
            DEVICES: {"by_user": {}},
        },
    )
    assert apply_new_snapshot(directory).marked_findings == ()
    assert all(state.snapshot_mark is None for state in read_logbook(directory).findings().values())
    if change == "clean":
        data = {
            REPORT: [console("operator", mfa_active="true", password_last_used=days_ago(1))],
            AUTH: authorization(identity_user("operator")),
        }
    else:
        data = {
            REPORT: [affected, {**affected, "user": "extra", "arn": identity_user("extra")["Arn"]}],
            AUTH: authorization(
                attached, identity_user("extra", UserPolicyList=[{"PolicyName": "ExtraPolicy"}])
            ),
        }
    observed = _take_iam(directory, **data)
    assert set(apply_new_snapshot(directory).marked_findings) == set(ids.values()) - {ids[ROTATION]}
    log = read_logbook(directory)
    states = log.findings()
    assert list(states) == list(baseline)
    assert len(log.by_type("finding_to_revalidate")) == 4
    for finding_id, state in states.items():
        assert state.proposal == baseline[finding_id].proposal
        assert state.snapshot_mark.snapshot == observed.name
        assert state.snapshot_mark.changes == (
            "Han cambiado las identidades o credenciales de IAM afectadas.",
        )
        assert state.needs_revalidation is (finding_id != ids[ROTATION])
    assert states[accepted_id].accepted is not None
    assert states[ids[ROTATION]].discard is not None
    assert states[ids[DIRECT]].undecided and states[ids[INACTIVITY]].undecided
    apply_new_snapshot(directory)
    assert read_logbook(directory).entries == log.entries
    append(
        directory,
        {
            "type": "finding_revalidated",
            "finding_id": accepted_id,
            "basis": "auditor_declaration",
            "statement": "Reviewed the latest known affected identities.",
            "source_turn_id": "review",
        },
    )
    _take_iam(directory, **data)
    assert accepted_id not in apply_new_snapshot(directory).marked_findings
    assert not read_logbook(directory).findings()[accepted_id].needs_revalidation


def test_verified_empty_key_list_marks_existing_proposal_but_missing_list_does_not(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    listed = {
        "UserName": "service-user",
        "AccessKeyId": "synthetic-id",
        "Status": "Active",
        "CreateDate": days_ago(120),
    }
    _take_iam(directory, **{KEY_USE: [listed]})
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-4")
    [state] = read_logbook(directory).findings().values()
    assert state.proposal.category == ROTATION
    _take_iam(directory, **{KEY_USE: [{**listed, "Status": "unknown"}]})
    assert apply_new_snapshot(directory).marked_findings == ()
    _take_iam(directory)
    assert apply_new_snapshot(directory).marked_findings == ()
    cleared = _take_iam(directory, **{KEY_USE: []})
    assert apply_new_snapshot(directory).marked_findings == ("H-1",)
    assert read_logbook(directory).findings()["H-1"].snapshot_mark.snapshot == cleared.name


def test_listed_key_changes_revalidate_even_when_issuance_time_is_the_same(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    key = {
        "UserName": "service-user",
        "AccessKeyId": "synthetic-first-id",
        "Status": "Active",
        "CreateDate": days_ago(120),
    }
    _take_iam(directory, **{KEY_USE: [key]})
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id="phase-4")
    [state] = read_logbook(directory).findings().values()
    assert state.proposal.category == ROTATION
    _take_iam(directory, **{KEY_USE: [{**key, "AccessKeyId": "synthetic-replacement-id"}]})
    assert apply_new_snapshot(directory).marked_findings == ("H-1",)
    [marked] = read_logbook(directory).findings().values()
    assert marked.proposal == state.proposal
    assert "synthetic-" not in " ".join(marked.snapshot_mark.changes)


def test_mark_survives_reopen_and_new_review_until_reclosure(tmp_path):
    phase = _phase()
    original = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, original)
    first = close_phase(tmp_path, phase.id, phases=(phase,))
    changed = _take(tmp_path, [{"id": "two"}])

    reopened = reopen_phase(tmp_path, phase.id, reason="Review new evidence", phases=(phase,))
    record_resolution(
        tmp_path,
        phase.id,
        phase.items[0].id,
        basis="evidence",
        conclusion="Checked the changed resource.",
        citations=[{"snapshot": changed, "key": "demo/items", "region": "us-east-1"}],
        phases=(phase,),
    )
    view = read_logbook(tmp_path)
    in_progress = summarize_phase(phase.id, view, tmp_path, phases=(phase,))
    assert in_progress.status is PhaseStatus.in_progress
    assert in_progress.last_closure == first
    assert in_progress.later_evidence

    second = close_phase(tmp_path, phase.id, phases=(phase,))
    view = read_logbook(tmp_path)
    closed = summarize_phase(phase.id, view, tmp_path, phases=(phase,))
    assert closed.status is PhaseStatus.closed
    assert closed.last_closure == second
    assert not closed.later_evidence
    assert [entry for entry in view.entries if entry.type == "phase_closed"] == [first, second]
    assert [entry for entry in view.entries if entry.type == "phase_reopened"] == [reopened]


def test_mark_survives_a_full_snapshot_that_restores_old_evidence(tmp_path):
    phase = _phase()
    original = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, original)
    close_phase(tmp_path, phase.id, phases=(phase,))
    _take(tmp_path, [{"id": "two"}])
    _take(tmp_path, [{"id": "one"}])

    summary = summarize_phase(phase.id, read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert summary.items[0].state is PointState.reviewed
    assert summary.later_evidence


def test_new_identical_full_does_not_remark_a_phase_reclosed_on_stale_citations(tmp_path):
    phase = _phase()
    original = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, original)
    close_phase(tmp_path, phase.id, phases=(phase,))
    _take(tmp_path, [{"id": "two"}])
    reopen_phase(tmp_path, phase.id, reason="Acknowledge limitations", phases=(phase,))
    latest = close_phase(tmp_path, phase.id, phases=(phase,))
    assert latest.declared_limitations == ("1.1",)
    _take(tmp_path, [{"id": "two"}])

    summary = summarize_phase(phase.id, read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert summary.items[0].state is PointState.revalidate
    assert not summary.later_evidence

    _take(tmp_path, [{"id": "three"}])
    summary = summarize_phase(phase.id, read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert summary.later_evidence


def test_retry_complement_is_not_a_later_full_snapshot(tmp_path):
    phase = _phase()
    original = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, original)
    close_phase(tmp_path, phase.id, phases=(phase,))
    identical = _take(tmp_path, [{"id": "one"}])
    take_snapshot(
        tmp_path,
        _context(),
        collectors=(MutableCollector([{"id": "two"}]),),
        kind="complement",
        parent=identical,
    )

    summary = summarize_phase(phase.id, read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert summary.items[0].state is PointState.revalidate
    assert not summary.later_evidence


@pytest.mark.parametrize(
    "old_status,new_status,expected",
    [
        (CollectionStatus.access_denied, CollectionStatus.access_denied, PointState.blocked),
        (CollectionStatus.access_denied, CollectionStatus.collected, PointState.revalidate),
        (CollectionStatus.collected, CollectionStatus.access_denied, PointState.revalidate),
    ],
)
def test_cited_status_comparison_in_progress_and_impact(tmp_path, old_status, new_status, expected):
    class StatusCollector(MutableCollector):
        def __init__(self, status):
            self.status = status

        def collect(self, ctx):
            return [
                EvidenceEntry(
                    key="demo/items",
                    region="us-east-1",
                    status=self.status,
                    data=[{"id": "one"}] if self.status is CollectionStatus.collected else None,
                    api_calls=("demo:ListItems",),
                    collected_at=ctx.clock(),
                    error_code="Denied" if self.status is CollectionStatus.access_denied else None,
                    error_message="Denied"
                    if self.status is CollectionStatus.access_denied
                    else None,
                )
            ]

    phase = _phase()
    old = take_snapshot(tmp_path, _context(), collectors=(StatusCollector(old_status),)).name
    start_phase(tmp_path, phase.id, phases=(phase,))
    record_resolution(
        tmp_path,
        phase.id,
        "1.1",
        "blocked",
        reason="access gap",
        citations=[{"snapshot": old, "key": "demo/items", "region": "us-east-1"}],
        phases=(phase,),
    )
    take_snapshot(tmp_path, _context(), collectors=(StatusCollector(new_status),))
    view = current_snapshot(tmp_path)
    point = get_point_state(
        phase.items[0],
        read_logbook(tmp_path),
        tmp_path,
        phases=(phase,),
        current_snapshot_view=view,
    )
    applied = apply_new_snapshot(tmp_path, phases=(phase,), current_snapshot_view=view)
    assert point.state is expected
    assert bool(applied.affected) is (expected is PointState.revalidate)


def test_missing_live_citation_does_not_mark_phase_for_unrelated_snapshot(tmp_path):
    phase = _phase()
    _take(tmp_path, [{"id": "one"}])
    start_phase(tmp_path, phase.id, phases=(phase,))
    live = tmp_path / "live" / "proof.txt"
    live.parent.mkdir()
    live.write_text("proof")
    record_resolution(
        tmp_path,
        phase.id,
        "1.1",
        "reviewed",
        conclusion="checked",
        citations=[{"path": "live/proof.txt"}],
        phases=(phase,),
    )
    close_phase(tmp_path, phase.id, phases=(phase,))
    live.unlink()
    _take(tmp_path, [{"id": "two"}])
    applied = apply_new_snapshot(tmp_path, phases=(phase,))
    assert applied.affected == ()
    assert applied.marked_phases == ()
    summary = summarize_phase(phase.id, read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert summary.status is PhaseStatus.closed
    assert not summary.later_evidence


def test_corrupt_snapshot_view_revalidates_with_reason_without_breaking_phase_operations(tmp_path):
    phase = _phase()
    old = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old)
    (tmp_path / "snapshots" / old / "manifest.json").write_text("not json")
    logbook = read_logbook(tmp_path)
    point = get_point_state(phase.items[0], logbook, tmp_path, phases=(phase,))
    summary = summarize_phase(phase.id, logbook, tmp_path, phases=(phase,))
    assert point.state is PointState.revalidate
    assert point.problems and point.problems[0].reason
    assert summary.items[0].problems == point.problems
    assert summary.required_open == ("1.1",)
    closed = close_phase(tmp_path, phase.id, phases=(phase,))
    assert closed.declared_limitations == ("1.1",)


def test_phase_one_start_does_not_read_corrupt_snapshot(tmp_path):
    old = _take(tmp_path, [{"id": "one"}])
    (tmp_path / "snapshots" / old / "manifest.json").write_text("not json")
    assert start_phase(tmp_path, "phase-1", phases=(_phase(),)).entry.type == "phase_started"


def test_precomputed_view_is_accepted_by_revalidation_api(tmp_path, monkeypatch):
    from drystone.project import revalidation

    phase = _phase()
    old = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old)
    view = current_snapshot(tmp_path)
    monkeypatch.setattr(revalidation, "current_snapshot", lambda *_: pytest.fail("rebuilt view"))
    assert snapshot_impact(tmp_path, phases=(phase,), current_snapshot_view=view).point_count == 1
    assert apply_new_snapshot(tmp_path, phases=(phase,), current_snapshot_view=view).affected == ()


def test_optional_revalidated_point_also_marks_closed_phase(tmp_path):
    phase = _phase(optional=True)
    old_name = _take(tmp_path, [{"id": "one"}])
    _review(tmp_path, phase, old_name)
    close_phase(tmp_path, phase.id, phases=(phase,))
    _take(tmp_path, [{"id": "two"}])

    applied = apply_new_snapshot(tmp_path, phases=(phase,))

    assert [(item.phase_id, item.item_id) for item in applied.affected] == [("phase-1", "1.1")]
    assert applied.marked_phases == (phase.id,)
    summary = summarize_phase(phase.id, read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert summary.status is PhaseStatus.closed
    assert summary.later_evidence
