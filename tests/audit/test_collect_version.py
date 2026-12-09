"""Project snapshot manifest and raw recorder carry collection provenance."""

import platform
from pathlib import Path

from drystone.audit.raw import RawApiRecorder
from drystone.collect.base import CollectionContext
from drystone.collect.session import drystone_version
from drystone.core.evidence import load_snapshot
from drystone.project import snapshots


class SpyRawApiRecorder(RawApiRecorder):
    seen_version: str | None = None

    def __init__(self, root: Path, *, clock, version: str) -> None:
        type(self).seen_version = version
        super().__init__(root, clock=clock, version=version)


def test_project_snapshot_sets_current_custody_schema_host_and_identity(tmp_path):
    context = CollectionContext(
        session=object(),
        account_id="123456789012",
        regions=("eu-west-1",),
        collected_by="arn:aws:iam::123456789012:user/auditor",
    )
    name, _ = snapshots.take_snapshot(tmp_path, context, collectors=())
    manifest = load_snapshot(tmp_path / "snapshots" / name).manifest

    assert manifest.schema_version == 2
    assert manifest.host == platform.node()
    assert manifest.collected_by == "arn:aws:iam::123456789012:user/auditor"


def test_project_raw_recorder_uses_installed_drystone_version(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshots, "RawApiRecorder", SpyRawApiRecorder)
    context = CollectionContext(session=object(), account_id="123456789012", regions=("eu-west-1",))

    snapshots.take_snapshot(tmp_path, context, collectors=())

    assert SpyRawApiRecorder.seen_version == drystone_version()
