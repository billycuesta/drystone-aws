from drystone.audit.integrity import verify_snapshot
from drystone.cli import project_snapshot
from drystone.core.evidence import CollectionStatus, load_snapshot
from drystone.logbook.store import read_logbook
from drystone.mcp.capture.jobs import JobStore
from drystone.project import snapshots
from tests.cli.snapshot_support import FakeSession
from tests.mcp.test_capture_full import RegionalCollector
from tests.mcp.test_capture_full import confirmed as confirmed
from tests.mcp.test_capture_inventory import SECRET, call_capture, capture_server
from tests.mcp.test_capture_inventory import capture_project as capture_project
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory


def install_collectors(monkeypatch, collectors):
    monkeypatch.setattr(project_snapshot, "default_collectors", lambda: collectors)
    monkeypatch.setattr(snapshots, "default_collectors", lambda: collectors)


def test_retry_requires_full_snapshot_with_retryable_failures(confirmed):
    _, directory, session, server = confirmed
    store = JobStore(directory)
    inventory = store.latest()
    assert (
        call_capture(server, "snapshot_retry") == "No collection gaps that a retry can help with."
    )
    assert store.latest() == inventory
    assert session.calls == ["sts", "sts"]


def test_status_marks_retry_worthy_gaps_only(confirmed, monkeypatch):
    _, _, _, server = confirmed
    calls = []
    install_collectors(
        monkeypatch,
        (
            RegionalCollector("permissions", [CollectionStatus.access_denied], calls),
            RegionalCollector("internal", [CollectionStatus.error], calls, code="InternalError"),
            RegionalCollector("rate", [CollectionStatus.error], calls, code="ThrottlingException"),
            RegionalCollector("disabled", [CollectionStatus.service_disabled], calls),
            RegionalCollector("region", [CollectionStatus.error], calls, code="RegionNotEnabled"),
        ),
    )
    call_capture(server, "snapshot_full")
    status = call_capture(server, "snapshot_status")
    assert "Retryable failures: 2" in status
    details = status.split("Current snapshot gaps", 1)[1]
    for key in ("internal", "rate"):
        line = next(line for line in details.splitlines() if f"(test/{key})" in line)
        assert line.endswith("retry may help")
    denied_line = next(line for line in details.splitlines() if "(test/permissions)" in line)
    assert denied_line.endswith("access denied: fix permissions, then a retry can recover it")
    for key in ("disabled", "region"):
        line = next(line for line in details.splitlines() if f"(test/{key})" in line)
        assert line.endswith("retry will not help")
    inventory_gap = next(line for line in details.splitlines() if "(inventory/s3_buckets)" in line)
    assert inventory_gap.endswith("not part of a snapshot retry")


def test_retry_refuses_when_only_non_retry_worthy_gaps_remain(confirmed, monkeypatch):
    _, directory, session, server = confirmed
    calls = []
    install_collectors(
        monkeypatch,
        (
            RegionalCollector("disabled", [CollectionStatus.service_disabled], calls),
            RegionalCollector("region", [CollectionStatus.error], calls, code="OptInRequired"),
        ),
    )
    call_capture(server, "snapshot_full")
    store = JobStore(directory)
    full_job = store.latest()
    assert full_job.status == "completed"
    calls.clear()

    assert (
        call_capture(server, "snapshot_retry") == "No collection gaps that a retry can help with."
    )
    status = call_capture(server, "snapshot_status")
    assert "Retryable failures: 0" in status
    assert "retry may help" not in status
    assert calls == []
    assert session.calls == ["sts"] * 3
    assert store.latest() == full_job


def test_status_shows_confirmed_regions(confirmed):
    _, _, _, server = confirmed
    status = call_capture(server, "snapshot_status")
    assert "Confirmed regions: us-west-2" in status


def test_repeated_gap_with_the_same_cause_is_not_retryable(confirmed, monkeypatch):
    _, _, _, server = confirmed
    calls = []
    error = CollectionStatus.error
    install_collectors(
        monkeypatch,
        (
            RegionalCollector("internal", [error, error], calls, code="InternalError"),
            RegionalCollector("flaky", [error, CollectionStatus.collected], calls, code="Boom"),
        ),
    )
    call_capture(server, "snapshot_full")
    status = call_capture(server, "snapshot_status")
    assert "Retryable failures: 2" in status

    assert call_capture(server, "snapshot_retry").startswith("Retry job started:")
    status = call_capture(server, "snapshot_status")
    assert "Recovered (1):\n  test/flaky (us-west-2)" in status
    details = status.split("Current snapshot gaps", 1)[1]
    internal = next(line for line in details.splitlines() if "(test/internal)" in line)
    assert internal.endswith("same cause on two attempts; retry will not help")
    assert "Retryable failures: 0" in status
    assert "retry may help" not in status

    refused_after = len(calls)
    assert (
        call_capture(server, "snapshot_retry") == "No collection gaps that a retry can help with."
    )
    assert len(calls) == refused_after


def test_retry_relaunches_only_retryable_gaps(confirmed, monkeypatch):
    _, _, _, server = confirmed
    calls = []
    error = CollectionStatus.error
    denied = CollectionStatus.access_denied
    install_collectors(
        monkeypatch,
        (
            RegionalCollector("internal", [error, error, error], calls, code="InternalError"),
            RegionalCollector("flaky", [error, denied, denied], calls),
        ),
    )
    call_capture(server, "snapshot_full")
    calls.clear()

    assert call_capture(server, "snapshot_retry").startswith("Retry job started:")
    assert sorted(calls) == [("flaky", "us-west-2"), ("internal", "us-west-2")]
    status = call_capture(server, "snapshot_status")
    details = status.split("Current snapshot gaps", 1)[1]
    internal = next(line for line in details.splitlines() if "(test/internal)" in line)
    assert internal.endswith("same cause on two attempts; retry will not help")

    calls.clear()
    assert call_capture(server, "snapshot_retry").startswith("Retry job started:")
    assert calls == [("flaky", "us-west-2")]
    status = call_capture(server, "snapshot_status")
    assert "test/flaky (us-west-2): access_denied" in status
    assert "Retryable failures: 0" in status

    calls.clear()
    assert (
        call_capture(server, "snapshot_retry") == "No collection gaps that a retry can help with."
    )
    assert calls == []


def test_retry_seals_only_failed_collectors_and_reports_recovery(confirmed, monkeypatch):
    project, directory, session, server = confirmed
    calls = []
    ok = CollectionStatus.collected
    denied = CollectionStatus.access_denied
    error = CollectionStatus.error
    install_collectors(
        monkeypatch,
        (
            RegionalCollector("healthy", [ok], calls),
            RegionalCollector("transient", [denied, ok], calls),
            RegionalCollector("persistent", [error, denied, ok], calls),
        ),
    )
    call_capture(server, "snapshot_full")
    full = read_logbook(directory).entries[-1]
    assert full.kind == "full"
    store = JobStore(directory)
    full_job = store.latest()

    mismatch = FakeSession(account="999999999999")
    other = capture_server(project, directory.parent, mismatch, lambda *_: None)
    assert "Account mismatch" in call_capture(other, "snapshot_retry")
    assert mismatch.calls == ["sts"]
    assert store.latest() == full_job

    calls.clear()
    start = call_capture(server, "snapshot_retry")
    job = store.latest()
    assert start == f"Retry job started: {job.id}"
    assert calls == [("transient", "us-west-2"), ("persistent", "us-west-2")]
    complement = read_logbook(directory).entries[-1]
    assert (complement.kind, complement.parent) == ("complement", full.snapshot)
    path = directory / "snapshots" / complement.snapshot
    assert verify_snapshot(path).ok
    assert {entry.key: entry.status for entry in load_snapshot(path).entries} == {
        "test/transient": ok,
        "test/persistent": denied,
    }
    status = call_capture(server, "snapshot_status")
    assert "Status: completed" in status and "Kind: retry" in status
    assert f"Full snapshot: {full.snapshot}" in status and complement.snapshot in status
    assert "Recovered (1):\n  test/transient (us-west-2)" in status
    assert "Still failed (1):\n  test/persistent (us-west-2): access_denied" in status
    assert "Retryable failures: 0" in status
    assert SECRET not in status and SECRET not in (store.path / f"{job.id}.json").read_text()

    calls.clear()
    call_capture(server, "snapshot_retry")
    assert calls == [("persistent", "us-west-2")]
    status = call_capture(server, "snapshot_status")
    assert "Recovered (1):\n  test/persistent (us-west-2)" in status
    assert "Still failed (0):" in status
    assert "Retryable failures: 0" in status
    assert "access_denied=1" in status and "service_disabled=1" in status and "error=1" in status
    assert verify_snapshot(directory / "snapshots" / full.snapshot).ok
    last = store.latest()
    assert (
        call_capture(server, "snapshot_retry") == "No collection gaps that a retry can help with."
    )
    assert session.calls == ["sts"] * 5
    assert store.latest() == last
