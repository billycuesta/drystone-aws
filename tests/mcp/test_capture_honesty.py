from drystone.core.evidence import CollectionStatus
from drystone.mcp.capture.jobs import JobStore
from drystone.project.store import load_project, save_project
from tests.mcp.test_capture_full import RegionalCollector
from tests.mcp.test_capture_full import confirmed as confirmed
from tests.mcp.test_capture_inventory import call_capture, capture_server
from tests.mcp.test_capture_inventory import capture_project as capture_project
from tests.mcp.test_capture_inventory import fake_inventory as fake_inventory
from tests.mcp.test_capture_retry import install_collectors


def test_inventory_progress_and_summary_share_enabled_region_total(confirmed):
    _, _, _, server = confirmed
    status = call_capture(server, "snapshot_status")
    assert "2 enabled regions" in status
    assert "global inventory is an additional collector run" in status


def test_retry_status_explains_reference_tasks_and_entries(confirmed, monkeypatch):
    _, directory, _, server = confirmed
    calls = []
    install_collectors(
        monkeypatch,
        (
            RegionalCollector(
                "denied",
                [CollectionStatus.access_denied, CollectionStatus.access_denied],
                calls,
                code="AccessDenied",
            ),
            RegionalCollector(
                "transient",
                [CollectionStatus.error, CollectionStatus.collected],
                calls,
                code="InternalError",
            ),
        ),
    )
    call_capture(server, "snapshot_full")
    full = JobStore(directory).latest().result.snapshot
    call_capture(server, "snapshot_retry")
    status = call_capture(server, "snapshot_status")
    assert f"Reference full snapshot: {full}" in status
    assert "all non-collected full-snapshot keys" in status
    assert "one collector run may produce multiple evidence entries" in status
    assert "distinct collected (key, region) entries in the current snapshot family" in status
    assert "access denied: fix permissions, then a retry can recover it" in status


def test_access_denied_only_still_permits_retry(confirmed, monkeypatch):
    _, directory, _, server = confirmed
    calls = []
    install_collectors(
        monkeypatch,
        (
            RegionalCollector(
                "denied",
                [CollectionStatus.access_denied, CollectionStatus.collected],
                calls,
                code="AccessDenied",
            ),
        ),
    )
    call_capture(server, "snapshot_full")
    assert "Retryable failures: 0" in call_capture(server, "snapshot_status")
    assert "Retry job started" in call_capture(server, "snapshot_retry")
    assert calls == [("denied", "us-west-2")] * 2
    assert JobStore(directory).latest().status == "completed"


def test_spanish_capture_guidance_uses_saved_project(confirmed, monkeypatch):
    project, directory, session, _ = confirmed
    saved = load_project(project.slug, base=directory.parent).model_copy(update={"language": "es"})
    save_project(project.slug, saved, base=directory.parent)
    server = capture_server(saved, directory.parent, session, lambda *_: None)
    install_collectors(
        monkeypatch,
        (RegionalCollector("denied", [CollectionStatus.access_denied], [], code="AccessDenied"),),
    )
    call_capture(server, "snapshot_full")
    status = call_capture(server, "snapshot_status")
    assert "acceso denegado: corrija los permisos" in status
    assert "entradas (clave, región) recopiladas" in status


def test_credential_source_validation_error_retains_code(tmp_path):
    from tests.collect.aws.test_credential_markers import CASES, _denied_body, snapshot

    service, key, fixture, _ = CASES[6]
    assert key == "cloudformation/credential_markers"
    expected, _, _ = fixture[0]
    view, _ = snapshot(
        tmp_path, service, key, [(expected, 400, _denied_body(service, "ValidationError"))]
    )
    entry = view[key, "us-east-1"][0]
    assert entry.status is CollectionStatus.error
    assert entry.error_code == entry.error_message == "ValidationError"
