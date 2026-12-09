import os
from io import StringIO

import pytest

from drystone.cli.main import build_parser, main
from drystone.mcp.capture.jobs import JobStore
from drystone.mcp.server import build_server
from tests.cli.snapshot_support import FakeSession
from tests.mcp.test_capture_inventory import call_capture
from tests.mcp.test_capture_inventory import capture_project as capture_project
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory


def test_project_server_routes_capture_tools(capture_project):
    project, directory = capture_project
    server = build_server(project.slug, base=directory.parent)
    assert call_capture(server, "snapshot_status") == "No capture job found."


def test_pending_project_does_not_run_capture_before_creation(tmp_path):
    server = build_server("missing", base=tmp_path, pending=True)
    assert (
        call_capture(server, "snapshot_inventory") == "Project not created yet; use project_create"
    )
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize("assigned", [True, False])
def test_capture_run_is_hidden_and_checks_worker_ownership(
    capture_project, fake_inventory, assigned
):
    project, directory = capture_project
    store = JobStore(directory)
    with store.locked():
        job = store.create("inventory", pid=os.getpid() if assigned else os.getppid())
    assert "capture" not in build_parser().format_help()
    out, err = StringIO(), StringIO()
    session = FakeSession()
    code = main(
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
    assert out.getvalue() == err.getvalue() == ""
    if assigned:
        assert code == 0
        assert store.read(job.id).status == "awaiting_regions"
        assert session.calls == ["sts"]
    else:
        assert code != 0
        assert store.read(job.id) == job
        assert not session.calls
