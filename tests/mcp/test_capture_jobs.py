import json
import os
import subprocess
import sys

from drystone.mcp.capture.jobs import PROGRESS_LIMIT, JobStore, ProgressLog
from drystone.mcp.capture.runner import spawn_capture


def test_jobs_are_project_local_and_readable_by_another_store(tmp_path):
    store = JobStore(tmp_path)
    assert store.latest() is None
    with store.locked():
        job = store.create("inventory", pid=os.getpid())
    path = tmp_path / "mcp" / "jobs" / f"{job.id}.json"
    assert json.loads(path.read_text())["status"] == "running"
    assert path.stat().st_mode & 0o777 == 0o600
    assert job.started_at is not None
    assert job.finished_at is None

    reader = JobStore(tmp_path)
    assert reader.latest() == reader.read(job.id) == job
    assert reader.read("../../project") is None
    with store.locked():
        finished = store.finish(job.id, "failed")
    assert reader.read(job.id) == finished
    assert finished.finished_at is not None


def test_saved_job_with_legacy_reopened_count_is_readable_without_a_mark(tmp_path):
    store = JobStore(tmp_path)
    with store.locked():
        job = store.create("full", pid=os.getpid())
        store.finish(job.id, "completed")
    path = store.path / f"{job.id}.json"
    old = json.loads(path.read_text())
    old["result"] = {
        "snapshot": "previous-full",
        "signing": "not requested",
        "collected": 6,
        "gaps_by_status": {},
        "retryable": 0,
        "affected_points": 2,
        "reopened_phases": 1,
    }
    path.write_text(json.dumps(old))

    result = store.read(job.id).result
    assert result.snapshot == "previous-full"
    assert result.affected_points == 2
    assert result.marked_phases is None
    assert "reopened_phases" not in result.model_dump()


def test_dead_pid_is_persisted_as_interrupted(tmp_path):
    with subprocess.Popen([sys.executable, "-c", "pass"]) as child:
        child.wait()
    store = JobStore(tmp_path)
    with store.locked():
        job = store.create("inventory", pid=child.pid)
    interrupted = store.latest()
    assert interrupted.status == "interrupted"
    assert interrupted.finished_at is not None
    assert store.read(job.id) == interrupted
    assert json.loads((store.path / f"{job.id}.json").read_text())["status"] == "interrupted"


def test_progress_log_keeps_only_a_bounded_tail(tmp_path):
    store = JobStore(tmp_path)
    with store.locked():
        job = store.create("inventory", pid=os.getpid())
    out = ProgressLog(store, job.id)
    for number in range(PROGRESS_LIMIT + 3):
        out.write(f"\rStep {number}   ")
        out.flush()
    out.write("\n")
    assert store.read(job.id).progress == tuple(
        f"Step {number}" for number in range(3, PROGRESS_LIMIT + 3)
    )


def test_runner_detaches_with_no_session_streams(monkeypatch, tmp_path):
    calls = []

    class Process:
        pid = 42

        def __init__(self, argv, **kwargs):
            calls.append((argv, kwargs))

        def wait(self):
            pass

    monkeypatch.setattr(subprocess, "Popen", Process)
    assert spawn_capture("audit", tmp_path, "test-job") == 42
    [(argv, kwargs)] = calls
    assert argv[-8:] == [
        "capture",
        "run",
        "--project",
        "audit",
        "--projects-dir",
        str(tmp_path),
        "--job",
        "test-job",
    ]
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == kwargs["stdout"] == kwargs["stderr"] == subprocess.DEVNULL
