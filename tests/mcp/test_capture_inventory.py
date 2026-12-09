import asyncio
import re

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp.types import TextContent

from drystone.audit.integrity import verify_snapshot
from drystone.collect import CollectionProgress
from drystone.collect.aws import inventory
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.inventory import propose_inventory
from drystone.logbook.store import read_logbook
from drystone.project.store import create_project
from tests.cli.snapshot_support import FakeSession
from tests.project.test_project_store import make_project

SECRET = "AKIAIOSFODNN7EXAMPLE"


def capture_server(project, root, session, runner):
    # Keep all credential providers and process creation fake in MCP tests.
    from drystone.mcp.capture import register_capture_tools

    server = MCPServer("capture-test")
    register_capture_tools(
        server, project.slug, root, session_factory=lambda _: session, runner=runner
    )
    return server


async def tool_text(client, tool, arguments=None):
    result = await client.call_tool(tool, arguments)
    assert not result.is_error, result.content
    return "\n".join(part.text for part in result.content if isinstance(part, TextContent))


def call_capture(server, tool, arguments=None):
    async def call():
        async with Client(InMemoryTransport(server)) as client:
            return await tool_text(client, tool, arguments)

    return asyncio.run(call())


@pytest.fixture
def capture_project(tmp_path):
    project = make_project(regions=("us-east-1",))
    return project, create_project(project, base=tmp_path)


@pytest.fixture
def fake_inventory(monkeypatch):
    def collect(ctx, *, progress):
        assert ctx.collected_by.endswith(":user/auditor")
        progress(CollectionProgress(1, 1, "inventory", "us-east-1"))

        def entry(key, region, status, data=None, api="ec2:DescribeInstances"):
            error = status is not CollectionStatus.collected
            return EvidenceEntry(
                key=f"inventory/{key}",
                region=region,
                status=status,
                data=data,
                api_calls=(api,),
                collected_at=ctx.clock(),
                error_code=SECRET if error else None,
                error_message=SECRET if error else None,
            )

        regions = entry(
            "regions",
            "global",
            CollectionStatus.collected,
            [
                {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
                {"RegionName": "us-west-2", "OptInStatus": "opt-in-not-required"},
                {"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"},
            ],
            "ec2:DescribeRegions",
        )
        regional = (
            entry("ec2_instances", "us-east-1", CollectionStatus.collected, {"count": 1}),
            entry("ec2_instances", "us-west-2", CollectionStatus.access_denied),
            entry(
                "ec2_volumes",
                "us-west-2",
                CollectionStatus.service_disabled,
                api="ec2:DescribeVolumes",
            ),
        )
        global_entries = (
            entry("s3_buckets", "global", CollectionStatus.error, api="s3:ListAllMyBuckets"),
        )
        return (regions, *regional, *global_entries), propose_inventory(
            regions, regional, global_entries
        )

    monkeypatch.setattr(inventory, "collect_inventory", collect)


def test_sts_mismatch_is_refused_before_creating_a_job(capture_project):
    project, directory = capture_project
    session = FakeSession(account="999999999999")

    def no_start(*args):
        pytest.fail("runner invoked before STS verification")

    server = capture_server(project, directory.parent, session, no_start)
    assert "Account mismatch" in call_capture(server, "snapshot_inventory")
    assert session.calls == ["sts"]
    assert not (directory / "mcp" / "jobs").exists()


def test_inventory_status_exposes_sealed_results_and_explicit_gaps(capture_project, fake_inventory):
    project, directory = capture_project
    server = capture_server(project, directory.parent, FakeSession(), lambda *_: None)

    start = call_capture(server, "snapshot_inventory")
    job_id = re.search(r"\b[0-9a-f]{32}\b", start).group()
    status = call_capture(server, "snapshot_status", {"job_id": job_id})
    latest = call_capture(server, "snapshot_status")
    assert f"Job: {job_id}" in latest
    assert "Status: awaiting_regions" in status
    assert "Collecting evidence" in status
    assert "Proposed regions: us-east-1" in status
    assert "us-east-1: 1 EC2 instance" in status
    assert "Incomplete regions: us-west-2" in status
    assert "Not enabled in the account: ap-east-1" in status
    assert "access_denied" in status and "ec2:DescribeInstances" in status
    assert "service_disabled" in status and "ec2:DescribeVolumes" in status
    assert "error" in status and "s3:ListAllMyBuckets" in status
    assert SECRET not in status
    assert "<drystone-untrusted" in status

    [entry] = read_logbook(directory).entries
    assert entry.kind == "inventory"
    assert entry.snapshot in status
    assert verify_snapshot(directory / "snapshots" / entry.snapshot).ok


def test_second_start_is_refused_across_server_instances(capture_project):
    import os

    project, directory = capture_project
    calls = []

    def hold(*args):
        calls.append(args)
        return os.getpid()

    first, second = (
        capture_server(project, directory.parent, FakeSession(), hold) for _ in range(2)
    )
    assert "Inventory job started" in call_capture(first, "snapshot_inventory")
    assert "already running" in call_capture(second, "snapshot_inventory")
    assert "Status: running" in call_capture(second, "snapshot_status")
    assert len(calls) == 1


def test_raw_sts_and_collection_exceptions_are_not_returned(capture_project, monkeypatch):
    project, directory = capture_project
    server = capture_server(
        project, directory.parent, FakeSession(error=RuntimeError(SECRET)), lambda *_: None
    )
    response = call_capture(server, "snapshot_inventory")
    assert "Account could not be verified" in response and SECRET not in response

    def fail(*_args, **_kwargs):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(inventory, "collect_inventory", fail)
    server = capture_server(project, directory.parent, FakeSession(), lambda *_: None)
    call_capture(server, "snapshot_inventory")
    response = call_capture(server, "snapshot_status")
    assert "Status: failed" in response and SECRET not in response
    assert "Gaps are unknown" in response
    assert not read_logbook(directory).entries
