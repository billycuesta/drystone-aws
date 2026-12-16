"""Transferred region scope is the confirmed full-capture scope, not inventory coverage."""

import io
import json
import tarfile
from datetime import UTC, datetime

from drystone.audit.integrity import write_hashes
from drystone.cli.main import main
from drystone.core.evidence import EvidenceSnapshot, SnapshotManifest, save_snapshot
from drystone.logbook.store import append
from drystone.project import transfer
from drystone.project.store import create_project, load_project
from tests.project.test_project_store import make_project
from tests.project.test_snapshot_transfer import FakeCipher

ENABLED = (
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-central-1",
    "eu-north-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "ca-central-1",
    "sa-east-1",
    "af-south-1",
    "me-south-1",
)
CONFIRMED = ("us-east-1", "eu-west-1")


def _capture(project, name, kind, regions, *, inventory=None):
    now = datetime.now(UTC)
    folder = project / "snapshots" / name
    save_snapshot(
        EvidenceSnapshot(
            manifest=SnapshotManifest(
                account_id="123456789012",
                partition="aws",
                regions=regions,
                started_at=now,
                finished_at=now,
                drystone_version="test",
                parameters={
                    "kind": kind,
                    **({"inventory_snapshot": inventory} if inventory else {}),
                },
            ),
            entries=(),
        ),
        folder,
    )
    root_hash = write_hashes(folder).root
    append(
        project,
        {
            "type": "snapshot_collected",
            "snapshot": name,
            "kind": kind,
            "inventory_snapshot": inventory,
            "regions": list(regions),
            "root_hash": root_hash,
            "captured_at": now,
        },
    )


def test_new_import_uses_confirmed_full_regions_not_enabled_inventory(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(transfer, "GpgCipher", FakeCipher)
    root = tmp_path / "drystone" / "projects"
    source = create_project(make_project("source", regions=CONFIRMED), base=root)
    _capture(source, "inventory", "inventory", ENABLED)
    _capture(source, "full", "full", CONFIRMED, inventory="inventory")
    archive_path = tmp_path / "region-scope.gpg"
    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["snapshot", "export", "source", "--output", str(archive_path)], out=out, err=err) == 0
    ), err.getvalue()
    with tarfile.open(fileobj=io.BytesIO(archive_path.read_bytes()), mode="r:") as archive:
        descriptor = json.load(archive.extractfile("descriptor.json"))
    assert tuple(descriptor["regions"]) == CONFIRMED

    out, err = io.StringIO(), io.StringIO()
    assert (
        main(["snapshot", "import", str(archive_path), "--new", "offline"], out=out, err=err) == 0
    ), err.getvalue()
    assert load_project("offline", base=root).regions == CONFIRMED
    assert (root / "offline" / "snapshots" / "inventory").is_dir()
    assert (root / "offline" / "snapshots" / "full").is_dir()

    create_project(make_project("existing", regions=("ap-south-1",)), base=root)
    out, err = io.StringIO(), io.StringIO()
    assert main(["snapshot", "import", str(archive_path), "existing"], out=out, err=err) == 0, (
        err.getvalue()
    )
    assert load_project("existing", base=root).regions == ("ap-south-1",)
