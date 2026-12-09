from datetime import UTC, datetime

import pytest

from drystone.audit.integrity import verify_snapshot
from drystone.collect.base import CollectionContext, Collector
from drystone.core.evidence import (
    CollectionStatus,
    EvidenceEntry,
    EvidenceSnapshot,
    SnapshotManifest,
)
from drystone.logbook.store import read_logbook
from drystone.phases.models import Item, Phase
from drystone.phases.progress import close_phase, record_resolution, start_phase, summarize_phase
from drystone.project.snapshots import list_snapshots, take_snapshot


class OneCollector(Collector):
    service = "demo"
    scope = "regional"
    produces = {"demo/items": ("demo:ListItems",)}

    def __init__(self, fails=False):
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


def test_snapshot_is_sealed_with_private_modes_inside_project(tmp_path):
    context = CollectionContext(
        session=object(),
        account_id="123456789012",
        regions=("us-east-1",),
        clock=lambda: datetime.now(UTC),
    )
    result = take_snapshot(tmp_path, context, collectors=(OneCollector(),))
    name = result.name
    assert result.signing.status == "not requested"
    assert result.snapshot.manifest.parameters["kind"] == "full"
    target = tmp_path / "snapshots" / name
    assert target.parent == tmp_path / "snapshots"
    assert target.stat().st_mode & 0o777 == 0o700
    assert all(
        (path.stat().st_mode & 0o777) == (0o700 if path.is_dir() else 0o600)
        for path in target.rglob("*")
    )
    assert verify_snapshot(target).ok


def test_identical_full_snapshot_does_not_mark_a_closed_phase(tmp_path):
    context = CollectionContext(session=object(), account_id="123456789012", regions=("us-east-1",))
    old = take_snapshot(tmp_path, context, collectors=(OneCollector(),))
    phase = Phase(
        id="phase-1",
        number=1,
        title="Demo",
        objective="Check demo resources",
        milestone="Inventory reviewed",
        items=(
            Item(
                id="1.1",
                required=True,
                title="Demo resources",
                question="What resources exist?",
                why_it_matters="The inventory defines the scope.",
            ),
        ),
    )
    start_phase(tmp_path, phase.id, phases=(phase,))
    record_resolution(
        tmp_path,
        phase.id,
        "1.1",
        basis="evidence",
        conclusion="The regional inventory is empty.",
        citations=[{"snapshot": old.name, "key": "demo/items", "region": "us-east-1"}],
        phases=(phase,),
    )
    closure = close_phase(tmp_path, phase.id, phases=(phase,))
    take_snapshot(tmp_path, context, collectors=(OneCollector(),))

    summary = summarize_phase(phase.id, read_logbook(tmp_path), tmp_path, phases=(phase,))
    assert summary.last_closure == closure
    assert not summary.later_evidence


def test_legacy_full_snapshot_without_kind_still_reads_as_full(tmp_path):
    from drystone.audit.integrity import write_hashes
    from drystone.core.evidence import save_snapshot
    from drystone.project.snapshots import list_snapshots

    context = CollectionContext(session=object(), account_id="123456789012", regions=("us-east-1",))
    result = take_snapshot(tmp_path, context, collectors=(OneCollector(),))
    target = tmp_path / "snapshots" / result.name
    manifest = result.snapshot.manifest.model_copy(
        update={
            "parameters": {
                key: value
                for key, value in result.snapshot.manifest.parameters.items()
                if key != "kind"
            }
        }
    )
    import shutil

    shutil.rmtree(target)
    save_snapshot(result.snapshot.model_copy(update={"manifest": manifest}), target)
    write_hashes(target)

    assert list_snapshots(tmp_path)[0].kind == "full"


def test_failed_collection_leaves_no_snapshot_directory(tmp_path, monkeypatch):
    import drystone.project.snapshots as snapshots

    context = CollectionContext(session=object(), account_id="123456789012", regions=("us-east-1",))

    def fail(*args, **kwargs):
        raise RuntimeError("collection aborted")

    monkeypatch.setattr(snapshots, "run_collectors", fail)
    with pytest.raises(RuntimeError, match="collection aborted"):
        snapshots.take_snapshot(tmp_path, context, collectors=(OneCollector(),))
    assert list((tmp_path / "snapshots").iterdir()) == []


class SharedEc2Collector(Collector):
    service = "ec2"
    produces = {"ec2/shared_probe": ("ec2:DescribeRegions",)}

    def __init__(self, fail_east=True):
        self.fail_east = fail_east
        self.calls = []

    def collect(self, ctx):
        self.calls.extend(ctx.regions)
        if self.fail_east and "us-east-1" in ctx.regions:
            raise RuntimeError("temporary failure")
        return [
            EvidenceEntry(
                key="ec2/shared_probe",
                region=region,
                status=CollectionStatus.collected,
                data={},
                api_calls=("ec2:DescribeRegions",),
                collected_at=ctx.clock(),
            )
            for region in ctx.regions
        ]


class SharedEc2OtherCollector(Collector):
    service = "ec2"
    produces = {"ec2/other_probe": ("ec2:DescribeRegions",)}

    def __init__(self):
        self.calls = []

    def collect(self, ctx):
        self.calls.extend(ctx.regions)
        return [
            EvidenceEntry(
                key="ec2/other_probe",
                region=region,
                status=CollectionStatus.collected,
                data={},
                api_calls=("ec2:DescribeRegions",),
                collected_at=ctx.clock(),
            )
            for region in ctx.regions
        ]


def test_complement_retries_only_failed_key_owner_and_regions(tmp_path):
    from drystone.audit.integrity import verify_snapshot
    from drystone.project.snapshots import current_snapshot, retry_snapshot

    context = CollectionContext(
        session=object(), account_id="123456789012", regions=("us-east-1", "us-west-2")
    )
    failed_collector = SharedEc2Collector()
    other_collector = SharedEc2OtherCollector()
    collectors = (failed_collector, other_collector)
    original_name, _ = take_snapshot(tmp_path, context, collectors=collectors)
    original = tmp_path / "snapshots" / original_name
    original_hash = (original / "hashes.json").read_bytes()
    failed_collector.fail_east = False

    complement = retry_snapshot(tmp_path, original_name, context, collectors=collectors)

    assert failed_collector.calls == ["us-east-1", "us-west-2", "us-east-1"]
    assert other_collector.calls == ["us-east-1", "us-west-2"]
    assert verify_snapshot(original).ok
    assert (original / "hashes.json").read_bytes() == original_hash
    assert complement.snapshot.manifest.parameters["kind"] == "complement"
    assert complement.snapshot.manifest.parameters["parent"] == original_name
    combined = current_snapshot(tmp_path)
    assert combined[("ec2/shared_probe", "us-east-1")][1] == complement.name
    assert combined[("ec2/other_probe", "us-east-1")][1] == original_name
    calls = (list(failed_collector.calls), list(other_collector.calls))
    snapshots_before = set((tmp_path / "snapshots").iterdir())
    with pytest.raises(ValueError, match="no failed evidence"):
        retry_snapshot(tmp_path, original_name, context, collectors=collectors)
    assert (failed_collector.calls, other_collector.calls) == calls
    assert set((tmp_path / "snapshots").iterdir()) == snapshots_before


def _status_snapshot(name, status, started_at):
    entry = EvidenceEntry(
        key="demo/items",
        region="us-east-1",
        status=status,
        data=[] if status is CollectionStatus.collected else None,
        api_calls=("demo:ListItems",),
        error_code=None if status is CollectionStatus.collected else "Denied",
        error_message=None if status is CollectionStatus.collected else status.value,
        collected_at=started_at,
    )
    manifest = SnapshotManifest(
        account_id="123456789012",
        partition="aws",
        regions=("us-east-1",),
        started_at=started_at,
        finished_at=started_at,
        drystone_version="test",
        parameters={"output": name},
    )
    return EvidenceSnapshot(manifest=manifest, entries=(entry,))


def test_latest_non_collected_status_replaces_prior_failure():
    from datetime import timedelta

    from drystone.project.snapshots import combined_snapshot

    started = datetime(2025, 1, 1, tzinfo=UTC)
    full = _status_snapshot("full", CollectionStatus.access_denied, started)
    complement = _status_snapshot(
        "complement", CollectionStatus.error, started + timedelta(seconds=1)
    )

    combined = combined_snapshot(full, [("complement", complement)])

    assert combined[("demo/items", "us-east-1")][0].status is CollectionStatus.error
    assert combined[("demo/items", "us-east-1")][1] == "complement"


def test_invalid_snapshot_kind_is_rejected_before_running_collectors(tmp_path):
    context = CollectionContext(session=object(), account_id="123456789012", regions=("us-east-1",))
    collector = OneCollector()

    with pytest.raises(ValueError, match="kind must be"):
        take_snapshot(tmp_path, context, collectors=(collector,), kind="invalid")

    assert collector.calls == []
    assert not (tmp_path / "snapshots").exists()


def test_complement_parent_is_required_before_running_collectors(tmp_path):
    context = CollectionContext(session=object(), account_id="123456789012", regions=("us-east-1",))
    collector = OneCollector()

    with pytest.raises(ValueError, match="requires a parent"):
        take_snapshot(tmp_path, context, collectors=(collector,), kind="complement")

    assert collector.calls == []
    assert not (tmp_path / "snapshots").exists()


def test_listing_reports_broken_snapshot_instead_of_raising(tmp_path):
    broken = tmp_path / "snapshots" / "broken"
    broken.mkdir(parents=True)
    result = list_snapshots(tmp_path)
    assert len(result) == 1
    assert result[0].name == "broken"
    assert result[0].problem
