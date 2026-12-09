import os
from datetime import timedelta

import pytest

from drystone.audit.integrity import write_hashes
from drystone.core.evidence import CollectionStatus
from drystone.mcp.capture.jobs import JobStore
from drystone.project.store import create_project
from tests.cli.snapshot_support import FakeSession
from tests.facts.test_tables import NOW, entry
from tests.mcp.test_capture_inventory import call_capture, capture_server
from tests.mcp.test_reading import save_full_snapshot, untrusted_payload
from tests.project.test_project_store import make_project


def _seal(directory, project, day, entries, **kwargs):
    started_at = NOW + timedelta(days=day)
    entries = [item.model_copy(update={"collected_at": started_at}) for item in entries]
    name = save_full_snapshot(directory, project, entries, started_at=started_at, **kwargs)
    write_hashes(directory / "snapshots" / name)
    return name


def _date(day):
    return (NOW + timedelta(days=day)).date().isoformat()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("job_status", [None, "running", "completed"])
def test_status_lists_latest_snapshots_independently_of_job(tmp_path, language, job_status):
    project = make_project(language=language, regions=("us-east-1", "us-west-2"))
    directory = create_project(project, base=tmp_path)
    denied = CollectionStatus.access_denied
    linked_inventory = _seal(
        directory,
        project,
        0,
        [entry("inventory/ec2_instances", "us-west-2", None, denied)],
        kind="inventory",
    )
    older_full = _seal(directory, project, 1, [])
    full = _seal(
        directory,
        project,
        2,
        [entry("ec2/instances", "us-east-1", None, denied)],
        inventory_snapshot=linked_inventory,
    )
    complement = _seal(
        directory,
        project,
        3,
        [entry("ec2/instances", "us-east-1", [])],
        kind="complement",
        parent=full,
    )
    inventory = _seal(
        directory,
        project.model_copy(update={"regions": ("us-west-2",)}),
        4,
        [
            entry("inventory/ec2_instances", "us-west-2", {"count": 0}),
            entry("inventory/ec2_volumes", "us-west-2", None, denied),
            entry("inventory/ec2_vpcs", "us-west-2", None, CollectionStatus.service_disabled),
        ],
        kind="inventory",
    )
    session = FakeSession()
    server = capture_server(project, tmp_path, session, lambda *_: pytest.fail("capture started"))
    arguments = None
    if job_status:
        store = JobStore(directory)
        with store.locked():
            job = store.create("retry", pid=os.getpid())
            if job_status == "completed":
                store.finish(job.id, "completed")
        arguments = {"job_id": job.id}

    text = call_capture(server, "snapshot_status", arguments)

    assert text.startswith("<drystone-untrusted ") and "No capture job found." not in text
    lines = untrusted_payload(text).splitlines()
    assert linked_inventory not in text and older_full not in text and complement not in text
    if job_status:
        assert lines[:3] == [f"Job: {job.id}", "Kind: retry", f"Status: {job_status}"]
    if language == "en":
        idle = "No capture is in progress."
        expected = [
            f"Latest inventory snapshot: {inventory} | Date: {_date(4)}"
            " | Regions: us-west-2 | Gaps: 2",
            f"Latest full snapshot: {full} | Date: {_date(2)}"
            " | Regions: us-east-1, us-west-2 | Gaps: 1",
        ]
    else:
        idle = "No hay ninguna captura en curso."
        expected = [
            f"Última foto de inventario: {inventory} | Fecha: {_date(4)}"
            " | Regiones: us-west-2 | Huecos: 2",
            f"Última foto completa: {full} | Fecha: {_date(2)}"
            " | Regiones: us-east-1, us-west-2 | Huecos: 1",
        ]
    assert (idle in lines) == (job_status != "running")
    assert lines[-2:] == expected
    assert not session.calls


@pytest.mark.parametrize("kind", ["inventory", "full"])
def test_status_reports_a_single_snapshot_without_a_job(tmp_path, kind):
    project = make_project(language="en")
    directory = create_project(project, base=tmp_path)
    name = _seal(directory, project, 0, [], kind=kind)
    server = capture_server(project, tmp_path, FakeSession(), lambda *_: None)
    text = call_capture(server, "snapshot_status")
    assert text.startswith("<drystone-untrusted ")
    assert untrusted_payload(text).splitlines() == [
        "No capture is in progress.",
        f"Latest {kind} snapshot: {name} | Date: {_date(0)} | Regions: us-east-1 | Gaps: 0",
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_status_without_snapshot_or_job_keeps_its_answer(tmp_path, language):
    project = make_project(language=language)
    create_project(project, base=tmp_path)
    server = capture_server(project, tmp_path, FakeSession(), lambda *_: None)
    assert call_capture(server, "snapshot_status") == "No capture job found."
