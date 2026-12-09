import os

import pytest

from drystone.audit.integrity import verify_snapshot
from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.capture import snapshot
from drystone.mcp.capture.jobs import JobStore
from drystone.mcp.capture.runner import run_capture
from tests.mcp.test_capture_full import RegionalCollector
from tests.mcp.test_capture_full import confirmed as confirmed
from tests.mcp.test_capture_inventory import call_capture, capture_server
from tests.mcp.test_capture_inventory import capture_project as capture_project
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory
from tests.mcp.test_capture_retry import install_collectors

_DEAD_PID = 2**31 - 1


class WorkerStopped(BaseException):
    """End collection without the normal worker completion path."""


def stop_worker(project, directory, session, job):
    with pytest.raises(WorkerStopped):
        run_capture(project.slug, directory.parent, job.id, session_factory=lambda _: session)
    with pytest.raises(ProcessLookupError):
        os.kill(_DEAD_PID, 0)
    with JobStore(directory).locked():
        JobStore(directory).set_pid(job.id, _DEAD_PID)


@pytest.mark.parametrize("kind", ["full", "retry"])
def test_interrupted_capture_preserves_progress_and_can_start_again(confirmed, monkeypatch, kind):
    project, directory, session, server = confirmed
    store = JobStore(directory)
    inventory = store.latest().result.snapshot
    calls = []
    ok, denied = CollectionStatus.collected, CollectionStatus.access_denied
    if kind == "retry":
        install_collectors(
            monkeypatch,
            (
                RegionalCollector("first", [denied, ok, ok], calls),
                RegionalCollector("second", [denied, WorkerStopped(), ok], calls),
            ),
        )
        call_capture(server, "snapshot_full")
    else:
        install_collectors(
            monkeypatch,
            (
                RegionalCollector("first", [ok, ok], calls),
                RegionalCollector("second", [WorkerStopped(), ok], calls),
            ),
        )

    original = read_logbook(directory)
    tool = f"snapshot_{kind}"
    waiting = capture_server(project, directory.parent, session, lambda *_: os.getpid())
    assert "job started" in call_capture(waiting, tool)
    job = store.latest()
    assert job.status == "running"
    stop_worker(project, directory, session, job)

    status = call_capture(server, "snapshot_status")
    assert "Status: interrupted" in status
    assert "Collector runs finished: 1/2 (last: first in us-west-2)" in status
    assert "Inventory retained:" in status and inventory in status
    assert "Unsealed work is not available as evidence." in status
    assert "Collected evidence entries:" not in status and "Coverage gaps:" not in status
    if kind == "retry":
        full = original.entries[-1].snapshot
        assert "Full snapshot retained:" in status and full in status
        assert verify_snapshot(directory / "snapshots" / full).ok
    assert store.latest().result is None
    assert read_logbook(directory) == original
    assert verify_snapshot(directory / "snapshots" / inventory).ok

    assert "job started" in call_capture(server, tool)
    assert store.latest().status == "completed"
    assert store.latest().id != job.id
    assert "Status: interrupted" in call_capture(server, "snapshot_status", {"job_id": job.id})
    final = read_logbook(directory).entries[-1]
    assert final.kind == ("full" if kind == "full" else "complement")
    assert verify_snapshot(directory / "snapshots" / final.snapshot).ok


def test_interruption_after_sealing_reports_snapshot_but_not_completed_review(
    confirmed, monkeypatch
):
    project, directory, session, server = confirmed
    install_collectors(monkeypatch, (RegionalCollector("one", [CollectionStatus.collected], []),))

    def stop_review(*args):
        raise WorkerStopped

    monkeypatch.setattr(snapshot, "revalidate_snapshot", stop_review)
    waiting = capture_server(project, directory.parent, session, lambda *_: os.getpid())
    call_capture(waiting, "snapshot_full")
    job = JobStore(directory).latest()
    stop_worker(project, directory, session, job)
    full = read_logbook(directory).entries[-1]
    assert full.kind == "full" and verify_snapshot(directory / "snapshots" / full.snapshot).ok
    status = call_capture(server, "snapshot_status")
    assert "Status: interrupted" in status
    assert "Sealed snapshot recorded:" in status and full.snapshot in status
    assert "Coverage gaps:" not in status and "Revalidation:" not in status
