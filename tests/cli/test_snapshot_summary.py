"""Regression coverage for the snapshot summary shared with MCP."""

from drystone.cli import project_snapshot
from drystone.collect.base import CollectionContext, Collector
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.project.snapshots import take_snapshot
from tests.cli.snapshot_support import ACCOUNT, NOW


def test_snapshot_summary_reports_none_yet(tmp_path):
    line, warning = project_snapshot.snapshot_summary(tmp_path)

    assert line == "Snapshot: none yet"
    assert warning is None


class SummaryCollector(Collector):
    service = "demo"
    scope = "regional"
    produces = {"demo/items": ("demo:ListItems",)}

    def collect(self, ctx):
        return [
            EvidenceEntry(
                key="demo/items",
                region=region,
                status=CollectionStatus.collected,
                data=[],
                api_calls=("demo:ListItems",),
                collected_at=ctx.clock(),
            )
            for region in ctx.regions
        ]


def create_summary_snapshot(tmp_path):
    return take_snapshot(
        tmp_path,
        CollectionContext(
            session=object(),
            account_id=ACCOUNT,
            regions=("us-east-1",),
            clock=lambda: NOW,
        ),
        collectors=(SummaryCollector(),),
    )


def test_snapshot_summary_reports_latest_full_snapshot(tmp_path):
    result = create_summary_snapshot(tmp_path)

    line, warning = project_snapshot.snapshot_summary(tmp_path)

    assert line == f"Snapshot: {result.name} · 1 regions · 0 not collected"
    assert warning is None


def test_snapshot_summary_reports_unavailable_with_warning(tmp_path, monkeypatch):
    create_summary_snapshot(tmp_path)
    monkeypatch.setattr(
        project_snapshot,
        "current_snapshot",
        lambda _directory: (_ for _ in ()).throw(OSError("snapshot cannot be read")),
    )

    line, warning = project_snapshot.snapshot_summary(tmp_path)

    assert line == "Snapshot: unavailable"
    assert "snapshot cannot be read" in warning
