import json
import os
from io import StringIO

import pytest
from mcp.types import ElicitResult

from drystone.audit.integrity import verify_snapshot
from drystone.cli import project_snapshot
from drystone.cli.main import main
from drystone.collect import Collector
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.logbook.store import append, read_logbook
from drystone.mcp.capture.jobs import JobStore
from drystone.mcp.capture.snapshot import run_snapshot
from drystone.mcp.findings import propose_finding
from drystone.mcp.server import build_server
from drystone.phases.progress import close_phase, record_resolution, start_phase
from drystone.project.store import load_project, save_project, save_regions
from tests.cli.snapshot_support import FakeSession
from tests.mcp.test_capture_inventory import SECRET, call_capture, capture_server
from tests.mcp.test_capture_inventory import capture_project as capture_project
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory
from tests.mcp.test_confirm import call_text
from tests.mcp.test_predefined_findings import (
    AUTH,
    INACTIVITY,
    PASSWORD_POLICY,
    REPORT,
    SUMMARY,
    authorization,
    console,
    identity_user,
    policy,
)


class RegionalCollector(Collector):
    def __init__(self, name, outcomes, calls, *, code=SECRET, message=SECRET):
        self.service = name
        self.key = f"test/{name}"
        self.produces = {self.key: ("ec2:DescribeInstances",)}
        self.outcomes = iter(outcomes)
        self.calls = calls
        self.code = code
        self.message = message

    def collect(self, ctx):
        (region,) = ctx.regions
        self.calls.append((self.service, region))
        status = next(self.outcomes)
        if isinstance(status, BaseException):
            raise status
        failed = status is not CollectionStatus.collected
        yield EvidenceEntry(
            key=self.key,
            region=region,
            status=status,
            api_calls=self.produces[self.key],
            collected_at=ctx.clock(),
            data=None if failed else [],
            error_code=self.code if failed else None,
            error_message=self.message if failed else None,
        )


@pytest.fixture
def confirmed(capture_project, fake_inventory):
    project, directory = capture_project
    session = FakeSession()
    server = capture_server(project, directory.parent, session, lambda *_: None)
    assert "Inventory job started" in call_capture(server, "snapshot_inventory")

    async def accept(ctx, params):
        return ElicitResult(action="accept", content={"regions": "us-west-2"})

    assert call_text(server, "snapshot_regions_confirm", callback=accept) == (
        "Confirmed region scope was recorded and saved."
    )
    return project, directory, session, server


def test_full_requires_latest_inventory_confirmation(capture_project, fake_inventory):
    project, directory = capture_project
    session = FakeSession()
    server = capture_server(project, directory.parent, session, lambda *_: None)
    refusal = "Confirm regions for the latest inventory before starting a full snapshot."
    assert call_capture(server, "snapshot_full") == refusal
    call_capture(server, "snapshot_inventory")
    assert call_capture(server, "snapshot_full") == refusal
    assert session.calls == ["sts"]
    assert JobStore(directory).latest().status == "awaiting_regions"


def test_full_refuses_scope_changes_after_confirmation(confirmed):
    project, directory, session, server = confirmed
    save_regions(project.slug, ("us-east-1",), base=directory.parent)
    assert call_capture(server, "snapshot_full") == (
        "Confirm regions for the latest inventory before starting a full snapshot."
    )
    assert session.calls == ["sts", "sts"]
    assert JobStore(directory).latest().kind == "inventory"


def test_full_reverifies_account_before_starting(confirmed):
    project, directory, _, _ = confirmed
    session = FakeSession(account="999999999999")

    def no_start(*args):
        pytest.fail("worker started without a verified account")

    server = capture_server(project, directory.parent, session, no_start)
    assert "Account mismatch" in call_capture(server, "snapshot_full")
    assert session.calls == ["sts"]
    assert JobStore(directory).latest().kind == "inventory"


@pytest.mark.parametrize("worker", ["in-process", "hidden-cli"])
def test_full_seals_linked_snapshot_and_reports_revalidated_coverage(
    confirmed, monkeypatch, worker
):
    project, directory, session, server = confirmed
    store = JobStore(directory)
    inventory = store.latest().result.snapshot
    calls = []
    collectors = (
        RegionalCollector("success", [CollectionStatus.collected], calls),
        RegionalCollector("denied", [CollectionStatus.access_denied], calls),
    )
    monkeypatch.setattr(project_snapshot, "default_collectors", lambda: collectors)
    applied = []
    revalidate = project_snapshot.apply_new_snapshot

    def track(*args, **kwargs):
        result = revalidate(*args, **kwargs)
        applied.append(result.snapshot)
        return result

    monkeypatch.setattr(project_snapshot, "apply_new_snapshot", track)
    if worker == "hidden-cli":
        server = capture_server(project, directory.parent, session, lambda *_: os.getpid())

    start = call_capture(server, "snapshot_full")
    job = store.latest()
    assert start == f"Full snapshot job started: {job.id}"
    if worker == "hidden-cli":
        assert job.status == "running"
        assert "already running" in call_capture(server, "snapshot_full")
        assert not calls
        out, err = StringIO(), StringIO()
        assert (
            main(
                [
                    "capture",
                    "run",
                    "--project",
                    project.slug,
                    "--projects-dir",
                    str(directory.parent),
                    "--job",
                    job.id,
                ],
                out=out,
                err=err,
                session_factory=lambda _: session,
            )
            == 0
        )
        assert out.getvalue() == err.getvalue() == ""

    assert calls == [("success", "us-west-2"), ("denied", "us-west-2")]
    full = read_logbook(directory).entries[-1]
    assert (full.kind, full.inventory_snapshot, full.regions) == ("full", inventory, ("us-west-2",))
    assert verify_snapshot(directory / "snapshots" / full.snapshot).ok
    assert applied == [full.snapshot]
    status = call_capture(server, "snapshot_status", {"job_id": job.id})
    assert "Status: completed" in status and "Kind: full" in status
    assert full.snapshot in status and inventory in status
    assert "Collected evidence entries: 3" in status
    assert "access_denied=2" in status and "service_disabled=1" in status and "error=1" in status
    assert "Retryable failures: 0" in status
    assert "Revalidation: 0 affected points, 0 phases with later evidence" in status
    assert SECRET not in status
    assert SECRET not in (store.path / f"{job.id}.json").read_text()
    assert "<drystone-untrusted" in status
    assert session.calls == ["sts"] * (4 if worker == "hidden-cli" else 3)


def test_second_full_reports_later_evidence_in_status_and_ui(confirmed, monkeypatch):
    project, directory, session, capture = confirmed
    store = JobStore(directory)
    collector = RegionalCollector(
        "changes",
        [CollectionStatus.collected, CollectionStatus.access_denied],
        [],
        code="AccessDenied",
        message="No longer accessible",
    )
    monkeypatch.setattr(project_snapshot, "default_collectors", lambda: (collector,))
    server = build_server(project.slug, base=directory.parent)
    phase_id = "phase-1"
    mark = "with later evidence"

    call_capture(capture, "snapshot_full")
    initial = store.latest().result.snapshot
    assert "Status: in_progress" in call_capture(server, "phase_start", {"phase_id": phase_id})
    record_resolution(
        directory,
        phase_id,
        "1.1",
        basis="evidence",
        conclusion="Checked the initial inventory.",
        citations=[{"snapshot": initial, "key": collector.key, "region": "us-west-2"}],
    )
    close_phase(directory, phase_id)
    assert mark not in call_capture(server, "phase_status")
    finding_id = propose_finding(
        directory,
        phase_id=phase_id,
        item_id="1.1",
        title="Inventory observation",
        description="Observation rests on collected inventory",
        severity="low",
        citations=[{"snapshot": initial, "key": collector.key, "region": "us-west-2"}],
    )

    def ui():
        return json.loads((directory / "mcp" / "ui_state.json").read_text())

    background = capture_server(project, directory.parent, session, lambda *_: os.getpid())
    call_capture(background, "snapshot_full")
    job = store.latest()
    assert job.status == "running"
    assert ui()["phase"]["later_evidence"] is False
    assert run_snapshot(project.slug, directory.parent, job.id, session_factory=lambda _: session)
    job = store.latest()
    assert job.status == "completed"
    assert job.result.snapshot != initial
    # No MCP call or new turn has refreshed the file since the worker finished.
    updated = ui()
    assert updated["phase"]["later_evidence"] is True
    assert updated["phase"]["items"][0]["state"] == "revalidate"
    assert updated["phases_with_later_evidence"] == [phase_id]
    assert [row["id"] for row in updated["findings_to_revalidate"]] == [finding_id]
    assert not read_logbook(directory).by_type("phase_reopened")
    status = call_capture(server, "snapshot_status", {"job_id": job.id})
    assert f"Revalidation: 1 affected points, 1 phase {mark}" in status
    assert "Findings awaiting revalidation: 1" in status
    assert "Hallazgos por revalidar" not in status
    assert read_logbook(directory).findings()[finding_id].needs_revalidation
    result = json.loads((store.path / f"{job.id}.json").read_text())["result"]
    assert result["marked_phases"] == 1
    assert "reopened_phases" not in result

    assert f"Status: closed · {mark}" in call_capture(server, "phase_status")
    assert f"Active phase status: closed · {mark}" in call_capture(server, "project_status")
    assert ui()["phase"]["later_evidence"] is True
    assert ui()["phases_with_later_evidence"] == [phase_id]

    saved = load_project(project.slug, base=directory.parent)
    save_project(
        project.slug, saved.model_copy(update={"active_phase": None}), base=directory.parent
    )
    assert f"Phases {mark}: {phase_id}" in call_capture(server, "project_status")
    assert ui()["phase"] is None
    assert ui()["phases_with_later_evidence"] == [phase_id]
    save_project(project.slug, saved, base=directory.parent)

    assert "reopened" in call_capture(server, "phase_reopen", {"phase_id": phase_id})
    assert f"Status: in_progress · {mark}" in call_capture(server, "phase_status")
    assert ui()["phase"]["later_evidence"] is True
    close_phase(directory, phase_id)
    assert mark not in call_capture(server, "phase_status")
    assert mark not in call_capture(server, "project_status")
    assert ui()["phase"]["later_evidence"] is False
    assert ui()["phases_with_later_evidence"] == []


@pytest.mark.parametrize("discarded", [False, True])
def test_full_worker_reviews_predefined_policy_findings(confirmed, monkeypatch, discarded):
    project, directory, _, capture = confirmed
    short = policy(MinimumPasswordLength=12)
    outcomes = iter(
        [
            (CollectionStatus.collected, short),
            (CollectionStatus.collected, short),
            (
                CollectionStatus.collected,
                policy(MinimumPasswordLength=12, ExpirePasswords=True, MaxPasswordAge=30),
            ),
            (CollectionStatus.access_denied, None),
            (CollectionStatus.collected, policy(MinimumPasswordLength="unknown")),
            (CollectionStatus.collected, policy()),
            (CollectionStatus.collected, policy(RequireNumbers=False)),
        ]
    )

    class PasswordPolicy(Collector):
        service = "iam"
        scope = "global"
        produces = {PASSWORD_POLICY: ("iam:GetAccountPasswordPolicy",)}

        def collect(self, ctx):
            status, data = next(outcomes)
            yield EvidenceEntry(
                key=PASSWORD_POLICY,
                region="global",
                status=status,
                api_calls=self.produces[PASSWORD_POLICY],
                collected_at=ctx.clock(),
                data=data,
                error_code="AccessDenied" if status is CollectionStatus.access_denied else None,
            )

    monkeypatch.setattr(project_snapshot, "default_collectors", lambda: (PasswordPolicy(),))
    store = JobStore(directory)

    def take_full():
        call_capture(capture, "snapshot_full")
        job = store.latest()
        assert job.status == "completed"
        return job.result.snapshot

    initial = take_full()
    [proposal] = read_logbook(directory).findings().values()
    assert proposal.proposal.citations[0].snapshot == initial
    assert not read_logbook(directory).by_type("phase_started")
    # Starting after snapshot review must not add another proposal.
    reopened = build_server(project.slug, base=directory.parent)
    assert "Phase started." in call_capture(reopened, "phase_start", {"phase_id": "phase-4"})
    finding_id = proposal.proposal.finding_id
    if discarded:
        append(
            directory,
            {
                "type": "finding_discarded",
                "finding_id": finding_id,
                "source_turn_id": "discard-test",
                "reason": "Auditor discarded the proposal",
            },
        )

    def current():
        log = read_logbook(directory)
        assert not log.by_type("item_reviewed") and not log.by_type("finding")
        assert tuple(log.findings()) == (finding_id,)
        state = log.findings()[finding_id]
        assert state.proposal == proposal.proposal
        return state

    for _ in range(4):
        assert take_full() != initial
        assert current().snapshot_mark is None

    clean = take_full()
    state = current()
    assert state.snapshot_mark.snapshot == clean
    assert state.needs_revalidation is not discarded
    assert f"Findings awaiting revalidation: {0 if discarded else 1}" in call_capture(
        reopened, "snapshot_status"
    )
    take_full()
    assert current() == state
    assert len(read_logbook(directory).by_type("finding_to_revalidate")) == 1


def test_snapshot_status_preserves_historical_progress(confirmed):
    _, directory, _, server = confirmed
    store = JobStore(directory)
    with store.locked():
        job = store.create("full", pid=os.getpid())
    historical = "Hallazgos por revalidar: 2"
    store.append_progress(job.id, (historical,))
    job_file = store.path / f"{job.id}.json"
    before = job_file.read_bytes()

    assert historical in call_capture(server, "snapshot_status", {"job_id": job.id})
    assert job_file.read_bytes() == before


def test_full_worker_addresses_identity_for_an_open_phase(confirmed, monkeypatch):
    project, directory, session, server = confirmed
    start_phase(directory, "phase-1")

    class SavedIAM(Collector):
        service = "iam"
        scope = "global"
        produces = {
            SUMMARY: ("iam:GetAccountSummary",),
            AUTH: ("iam:GetAccountAuthorizationDetails",),
            REPORT: ("iam:GetCredentialReport",),
        }

        def collect(self, ctx):
            data = {
                SUMMARY: {},
                AUTH: authorization(identity_user("auditor"), identity_user("former-operator")),
                REPORT: [
                    console(name, mfa_active="true") for name in ("auditor", "former-operator")
                ],
            }
            for key, value in data.items():
                yield EvidenceEntry(
                    key=key,
                    region="global",
                    status=CollectionStatus.collected,
                    api_calls=self.produces[key],
                    collected_at=ctx.clock(),
                    data=value,
                )

    monkeypatch.setattr(project_snapshot, "default_collectors", lambda: (SavedIAM(),))
    applied = []
    revalidate = project_snapshot.apply_new_snapshot

    def track(*args, **kwargs):
        applied.append(
            [row.entry.item_id for row in read_logbook(directory).by_type("item_reviewed")]
        )
        return revalidate(*args, **kwargs)

    monkeypatch.setattr(project_snapshot, "apply_new_snapshot", track)
    call_capture(server, "snapshot_full")
    job = JobStore(directory).latest()
    assert job.status == "completed"
    [row] = read_logbook(directory).by_type("item_reviewed")
    review = row.entry
    assert review.item_id == "1.1" and review.resolution == "reviewed"
    assert f"arn:{project.partition}:iam::{project.account_id}:user/auditor" in review.conclusion
    assert review.citations[0].snapshot == job.result.snapshot
    assert applied == [["1.1"]]
    [state] = read_logbook(directory).findings().values()
    assert state.undecided and state.proposal.category == INACTIVITY
    assert "former-operator" in state.proposal.description
    assert "auditor" not in state.proposal.description
    assert {citation.key for citation in state.proposal.citations} == {
        AUTH,
        REPORT,
        "snapshot/manifest",
    }
    append(
        directory,
        {
            "type": "finding_discarded",
            "finding_id": state.proposal.finding_id,
            "source_turn_id": "test",
            "reason": "Auditor discarded the inactive user proposal.",
        },
    )
    call_capture(server, "snapshot_full")
    assert JobStore(directory).latest().status == "completed"
    [after] = read_logbook(directory).findings().values()
    assert after.proposal == state.proposal and after.discard is not None
    assert after.snapshot_mark is None and not after.needs_revalidation
    assert session.calls == ["sts"] * 4


def test_status_describes_and_bounds_current_snapshot_gaps(confirmed, monkeypatch):
    project, directory, _, server = confirmed
    inventory = JobStore(directory).latest().result.snapshot
    token = f"[[evidence:{inventory}/inventory/regions@global]]"
    other = "210987654321"
    calls = []
    denied = RegionalCollector(
        "denied_resource",
        [CollectionStatus.access_denied],
        calls,
        code="AccessDenied",
        message=f"Cannot list resource with {SECRET}\n" + "word " * 200 + "end of long reason",
    )
    disabled = RegionalCollector(
        "disabled_resource",
        [CollectionStatus.service_disabled],
        calls,
        code="SubscriptionRequiredException",
        message="Service not subscribed",
    )
    error = RegionalCollector(
        "unavailable_resource",
        [CollectionStatus.error],
        calls,
        code="InternalError",
        message=f"Temporary API failure: account {project.account_id}; peer {other}; {token}",
    )
    extra = tuple(
        RegionalCollector(f"z_gap_{i:02}", [CollectionStatus.error], calls) for i in range(16)
    )
    monkeypatch.setattr(
        project_snapshot, "default_collectors", lambda: (denied, disabled, error, *extra)
    )
    call_capture(server, "snapshot_full")
    status = call_capture(server, "snapshot_status")

    assert "Current snapshot gaps (22):" in status
    assert "Denied Resource (test/denied_resource) | us-west-2 | access_denied" in status
    assert "AccessDenied | Cannot list resource with <secret:" in status
    assert "Disabled Resource (test/disabled_resource) | us-west-2 | service_disabled" in status
    assert "SubscriptionRequiredException | Service not subscribed" in status
    assert "Unavailable Resource (test/unavailable_resource) | us-west-2 | error" in status
    gap = f"Temporary API failure: account {project.account_id}; peer {other}; {token}"
    assert (
        f"InternalError | {gap.removesuffix(token)}"
        f"((evidence:{inventory} ∕ inventory/regions @ global))" in status
    )
    assert "12 more gaps not shown" in status
    assert "test/z_gap_15" not in status
    assert "end of long reason" not in status
    assert SECRET not in status
    job = JobStore(directory).latest()
    assert SECRET not in (JobStore(directory).path / f"{job.id}.json").read_text()
