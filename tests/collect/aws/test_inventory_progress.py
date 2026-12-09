from datetime import UTC, datetime
from types import SimpleNamespace

from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus, EvidenceEntry


def test_collect_inventory_forwards_progress_to_both_collector_runs(monkeypatch):
    from drystone.collect.aws import inventory

    now = datetime(2026, 10, 8, 12, 30, tzinfo=UTC)
    enabled = EvidenceEntry(
        key="inventory/regions",
        region="global",
        status=CollectionStatus.collected,
        data=[{"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"}],
        api_calls=("ec2:DescribeRegions",),
        collected_at=now,
    )
    calls = []

    def run(ctx, collectors, *, progress=None):
        calls.append(progress)
        return SimpleNamespace(entries=(enabled,) if len(calls) == 1 else ())

    monkeypatch.setattr(inventory, "run_collectors", run)

    def callback(_update):
        pass

    context = CollectionContext(
        session=object(),
        account_id="123456789012",
        clock=lambda: now,
    )

    entries, proposal = inventory.collect_inventory(context, progress=callback)

    assert calls == [callback, callback]
    assert entries == (enabled,)
    assert proposal.enabled_regions == ("us-east-1",)
