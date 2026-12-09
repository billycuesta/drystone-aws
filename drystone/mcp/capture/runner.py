"""Start capture outside the lifetime of the MCP stdio session."""

import os
import subprocess
import sys
from pathlib import Path
from threading import Thread

from drystone.cli import actions
from drystone.mcp.capture.inventory import run_inventory
from drystone.mcp.capture.jobs import JobStore
from drystone.mcp.capture.snapshot import run_snapshot
from drystone.project.store import project_dir

_PACKAGE_ROOT = Path(__file__).resolve().parents[3]


def run_capture(
    slug: str, root: Path, job_id: str, *, session_factory: actions.SessionFactory
) -> bool:
    """Route a detached worker by the job's recorded kind, not by caller input."""
    job = JobStore(project_dir(slug, base=root)).read(job_id)
    if job is None:
        return False
    if job.kind == "inventory":
        return run_inventory(slug, root, job_id, session_factory=session_factory)
    if job.kind in {"full", "retry"}:
        return run_snapshot(slug, root, job_id, session_factory=session_factory)
    return False


def spawn_capture(slug: str, root: Path, job_id: str) -> int:
    process = subprocess.Popen(
        [
            sys.executable,
            "-P",
            "-m",
            "drystone",
            "capture",
            "run",
            "--project",
            slug,
            "--projects-dir",
            str(root),
            "--job",
            job_id,
        ],
        env={**os.environ, "PYTHONPATH": str(_PACKAGE_ROOT)},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    # Reap the child if the server stays up, so dead workers aren't seen as zombies.
    Thread(target=process.wait, name="capture-reaper", daemon=True).start()
    return process.pid
