from datetime import UTC, datetime

from drystone.collect.base import CollectionContext, Collector
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.inventory import InventoryProposal
from drystone.logbook.store import read_logbook
from drystone.project.snapshots import (
    current_linked_inventory,
    current_snapshot,
    retry_snapshot,
    take_snapshot,
)

NOW = datetime(2026, 10, 8, 12, 30, tzinfo=UTC)


def proposal():
    return InventoryProposal(
        enabled_regions=("us-east-1", "us-west-2"),
        not_enabled_regions=("af-south-1",),
        active_regions=("us-west-2",),
        empty_regions=("us-east-1",),
        incomplete_regions=(),
        regional_counts={"us-east-1": {}, "us-west-2": {}},
        global_counts={},
    )


def inventory_entry(ctx, *, status=CollectionStatus.collected):
    return EvidenceEntry(
        key="inventory/ec2_instances",
        region="us-west-2",
        status=status,
        data=[] if status is CollectionStatus.collected else None,
        api_calls=("ec2:DescribeInstances",),
        error_code=None if status is CollectionStatus.collected else "AccessDenied",
        error_message=None if status is CollectionStatus.collected else "denied",
        collected_at=ctx.clock(),
    )


def context(regions=("us-east-1",)):
    return CollectionContext(
        session=object(),
        account_id="123456789012",
        regions=regions,
        clock=lambda: NOW,
    )


def install_inventory(monkeypatch, *, status=CollectionStatus.collected):
    import drystone.collect.aws.inventory as inventory

    seen = []

    def collect(ctx, *, progress=None):
        seen.append((ctx.raw_recorder, ctx.output_name, progress))
        return (inventory_entry(ctx, status=status),), proposal()

    monkeypatch.setattr(inventory, "collect_inventory", collect)
    return seen


def test_inventory_kind_seals_collect_inventory_result_once(tmp_path, monkeypatch):
    seen = install_inventory(monkeypatch)

    def callback(_update):
        pass

    result = take_snapshot(tmp_path, context(), kind="inventory", progress=callback)

    assert len(seen) == 1
    assert seen[0][0] is not None
    assert seen[0][1] == result.name
    assert seen[0][2] is callback
    assert result.inventory_proposal == proposal()
    assert result.snapshot.manifest.regions == proposal().enabled_regions
    assert result.snapshot.manifest.parameters["kind"] == "inventory"
    event = read_logbook(tmp_path).entries[-1]
    assert event.kind == "inventory"
    assert event.snapshot == result.name


class FullCollector(Collector):
    service = "demo"
    scope = "regional"
    produces = {"demo/items": ("demo:ListItems",)}

    def __init__(self, *, fails=False):
        self.fails = fails
        self.calls = []

    def collect(self, ctx):
        self.calls.extend(ctx.regions)
        if self.fails:
            raise RuntimeError("temporary failure")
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


def test_full_snapshot_links_inventory_and_current_view_includes_it(tmp_path, monkeypatch):
    install_inventory(monkeypatch)
    inventory = take_snapshot(tmp_path, context(), kind="inventory")
    full = take_snapshot(
        tmp_path,
        context(),
        collectors=(FullCollector(),),
        inventory_snapshot=inventory.name,
    )

    assert full.snapshot.manifest.parameters["inventory_snapshot"] == inventory.name
    full_event = read_logbook(tmp_path).entries[-1]
    assert full_event.inventory_snapshot == inventory.name
    view = current_snapshot(tmp_path)
    assert view[("inventory/ec2_instances", "us-west-2")][1] == inventory.name
    assert view[("demo/items", "us-east-1")][1] == full.name

    scoped = current_linked_inventory(
        tmp_path, "inventory/ec2_instances", account_id="123456789012", partition="aws"
    )
    assert scoped.snapshot == inventory.name
    assert scoped.reason is None
    assert [(r.region, r.status, r.entry) for r in scoped.regions] == [
        ("us-east-1", "not_collected", None)
    ]


def test_retry_does_not_retry_inventory_failures(tmp_path, monkeypatch):
    install_inventory(monkeypatch, status=CollectionStatus.access_denied)
    inventory = take_snapshot(tmp_path, context(), kind="inventory")
    collector = FullCollector(fails=True)
    full = take_snapshot(
        tmp_path,
        context(),
        collectors=(collector,),
        inventory_snapshot=inventory.name,
    )
    collector.fails = False

    retry_snapshot(tmp_path, full.name, context(), collectors=(collector,))

    assert collector.calls == ["us-east-1", "us-east-1"]
    view = current_snapshot(tmp_path)
    assert view[("inventory/ec2_instances", "us-west-2")][0].status is (
        CollectionStatus.access_denied
    )


def test_legacy_workload_inventory_snapshot_loads_original_rows_and_counts(tmp_path, monkeypatch):
    from drystone.collect.aws import inventory
    from drystone.core.evidence import load_snapshot
    from drystone.facts.inventory import propose_inventory

    rows = {
        "inventory/ec2_instances": [
            {"InstanceId": "i-legacy"},
            {"InstanceId": "i-unassigned", "IamInstanceProfile": None},
        ],
        "inventory/lambda_functions": [
            {"FunctionName": "name-only"},
            {
                "FunctionName": "fn-assigned",
                "FunctionArn": "arn:aws:lambda:us-west-2:123456789012:function:fn-assigned",
                "Role": "arn:aws:iam::123456789012:role/app",
            },
        ],
    }
    enabled = EvidenceEntry(
        key="inventory/regions",
        region="global",
        status=CollectionStatus.collected,
        data=[{"RegionName": "us-west-2", "OptInStatus": "opt-in-not-required"}],
        api_calls=("ec2:DescribeRegions",),
        collected_at=NOW,
    )
    entries = tuple(
        EvidenceEntry(
            key=key,
            region="us-west-2",
            status=CollectionStatus.collected,
            data={"count": len(resources), "resources": resources},
            api_calls=inventory.INVENTORY_ACTIONS[key],
            collected_at=NOW,
        )
        for key, resources in rows.items()
    )
    monkeypatch.setattr(
        inventory,
        "collect_inventory",
        lambda _ctx, **_: ((enabled, *entries), proposal()),
    )
    saved = take_snapshot(tmp_path, context(), kind="inventory")
    loaded = load_snapshot(tmp_path / "snapshots" / saved.name)
    workloads = [loaded.get(key, "us-west-2") for key in rows]
    for entry in workloads:
        assert entry is not None
        assert entry.model_dump()["data"] == {"count": 2, "resources": rows[entry.key]}
    counts = propose_inventory(loaded.get("inventory/regions", "global"), workloads, ())
    assert counts.active_regions == ("us-west-2",)
    assert counts.regional_counts == {"us-west-2": dict.fromkeys(rows, 2)}
    assert counts.non_default_regional_counts == counts.regional_counts
