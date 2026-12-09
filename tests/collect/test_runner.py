"""Tests for run_collectors: scheduling, failure isolation, contract, manifest."""

from datetime import timedelta

import pytest
from botocore.exceptions import ClientError

from drystone.collect.base import (
    CollectionContext,
    Collector,
    CollectorContractError,
    run_collectors,
)
from drystone.collect.session import drystone_version
from drystone.core.evidence import (
    CollectionStatus,
    EvidenceEntry,
    EvidenceSnapshot,
    load_snapshot,
    save_snapshot,
)

from .conftest import FIXED_TIME, stepping_clock


def make_entry(ctx: CollectionContext, key: str, region: str, action: str) -> EvidenceEntry:
    return EvidenceEntry(
        key=key,
        region=region,
        status=CollectionStatus.collected,
        data=[{"id": f"{key}@{region}"}],
        api_calls=(action,),
        collected_at=ctx.clock(),
    )


class OkGlobal(Collector):
    service = "globalsvc"
    scope = "global"
    produces = {"globalsvc/info": ("globalsvc:DescribeInfo",)}

    def __init__(self):
        self.calls = 0

    def collect(self, ctx):
        self.calls += 1
        return [make_entry(ctx, "globalsvc/info", "global", "globalsvc:DescribeInfo")]


class OkRegional(Collector):
    service = "regsvc"
    scope = "regional"
    produces = {"regsvc/things": ("regsvc:ListThings",)}

    def collect(self, ctx):
        return [
            make_entry(ctx, "regsvc/things", region, "regsvc:ListThings") for region in ctx.regions
        ]


class Exploding(Collector):
    service = "baddie"
    scope = "regional"
    produces = {
        "baddie/one": ("baddie:ReadOne",),
        "baddie/two": ("baddie:ReadTwo", "baddie:ReadMore"),
    }

    def collect(self, ctx):
        raise RuntimeError("collector exploded")


class WrongKey(Collector):
    service = "sneaky"
    scope = "global"
    produces = {"sneaky/declared": ("sneaky:Read",)}

    def collect(self, ctx):
        return [make_entry(ctx, "sneaky/undeclared", "global", "sneaky:Read")]


class WrongAction(Collector):
    service = "sneaky"
    scope = "global"
    produces = {"sneaky/declared": ("sneaky:Read",)}

    def collect(self, ctx):
        return [make_entry(ctx, "sneaky/declared", "global", "sneaky:Unauthorized")]


class TestScheduling:
    def test_global_collector_runs_once(self, ctx):
        collector = OkGlobal()
        snapshot = run_collectors(ctx, [collector])
        assert collector.calls == 1
        assert snapshot.entries[0].region == "global"

    def test_regional_collector_runs_per_region(self, ctx):
        snapshot = run_collectors(ctx, [OkRegional()])
        assert sorted(entry.region for entry in snapshot.entries) == ["eu-west-1", "us-east-1"]

    def test_regional_run_sees_only_its_region_in_ctx(self, ctx):
        seen = []

        class Spy(Collector):
            service = "spy"
            scope = "regional"
            produces = {"spy/things": ("spy:ListThings",)}

            def collect(self, run_ctx):
                seen.append(run_ctx.regions)
                return [make_entry(run_ctx, "spy/things", run_ctx.regions[0], "spy:ListThings")]

        run_collectors(ctx, [Spy()])
        assert list(seen) == [("eu-west-1",), ("us-east-1",)]


class TestFailureIsolation:
    def test_partial_yield_then_exception_keeps_good_entry_and_fills_gap(self, ctx):
        """Reviewer repro: yielding iam/a then raising must NOT duplicate iam/a."""

        class PartialThenRaise(Collector):
            service = "iam"
            scope = "global"
            produces = {"iam/a": ("iam:ReadA",), "iam/b": ("iam:ReadB",)}

            def collect(self, run_ctx):
                yield make_entry(run_ctx, "iam/a", "global", "iam:ReadA")
                raise RuntimeError("died mid-run")

        snapshot = run_collectors(ctx, [PartialThenRaise()])
        by_key = {e.key: e for e in snapshot.entries}
        assert set(by_key) == {"iam/a", "iam/b"}
        assert by_key["iam/a"].status is CollectionStatus.collected
        assert by_key["iam/b"].status is CollectionStatus.error
        assert by_key["iam/b"].error_code == "RuntimeError"
        assert by_key["iam/b"].data is None

    def test_empty_exception_message_still_builds_failure_entries(self, ctx):
        class EmptyMessage(Collector):
            service = "empty"
            scope = "global"
            produces = {"empty/value": ("empty:Read",)}

            def collect(self, run_ctx):
                raise RuntimeError()

        entry = run_collectors(ctx, [EmptyMessage()]).entries[0]
        assert entry.status is CollectionStatus.error
        assert entry.error_code == "RuntimeError"
        assert entry.error_message == "RuntimeError"

    def test_regional_partial_failure_keeps_other_region_results(self, ctx):
        class FirstRegionOnly(Collector):
            service = "regsvc"
            scope = "regional"
            produces = {"regsvc/things": ("regsvc:ListThings",)}

            def collect(self, run_ctx):
                if run_ctx.regions == ("eu-west-1",):
                    return [make_entry(run_ctx, "regsvc/things", "eu-west-1", "regsvc:ListThings")]
                raise RuntimeError("second region exploded")

        snapshot = run_collectors(ctx, [FirstRegionOnly()])
        by_region = {e.region: e for e in snapshot.entries}
        assert by_region["eu-west-1"].status is CollectionStatus.collected
        assert by_region["us-east-1"].status is CollectionStatus.error
        assert by_region["us-east-1"].error_code == "RuntimeError"

    def test_exception_yields_error_entry_per_key_per_region(self, ctx):
        snapshot = run_collectors(ctx, [Exploding()])
        assert len(snapshot.entries) == 4  # 2 keys x 2 regions, run never aborted
        for entry in snapshot.entries:
            assert entry.status is CollectionStatus.error
            assert entry.data is None
            assert entry.error_code == "RuntimeError"
            assert "collector exploded" in entry.error_message
        pairs = {(e.key, e.region) for e in snapshot.entries}
        assert pairs == {
            ("baddie/one", "eu-west-1"),
            ("baddie/one", "us-east-1"),
            ("baddie/two", "eu-west-1"),
            ("baddie/two", "us-east-1"),
        }

    def test_api_failure_status_classified_in_error_entries(self, ctx):
        class DeniedCollector(Collector):
            service = "baddie"
            scope = "global"
            produces = {"baddie/one": ("baddie:ReadOne",)}

            def collect(self, run_ctx):
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListThings"
                )

        entry = run_collectors(ctx, [DeniedCollector()]).entries[0]
        assert entry.status is CollectionStatus.access_denied
        assert entry.error_code == "AccessDenied"


class TestCompletenessContract:
    def test_silent_hole_filled_with_did_not_produce_error(self, ctx):
        class Lazy(Collector):
            service = "lazy"
            scope = "global"
            produces = {"lazy/a": ("lazy:ReadA",), "lazy/b": ("lazy:ReadB",)}

            def collect(self, run_ctx):
                return []

        by_key = {e.key: e for e in run_collectors(ctx, [Lazy()]).entries}
        assert set(by_key) == {"lazy/a", "lazy/b"}
        for entry in by_key.values():
            assert entry.status is CollectionStatus.error
            assert entry.error_code == "CollectorDidNotProduceKey"
            assert "did not produce declared key" in entry.error_message

    def test_partially_produced_collector_fills_only_missing_keys(self, ctx):
        class HalfLazy(Collector):
            service = "lazy"
            scope = "global"
            produces = {"lazy/a": ("lazy:ReadA",), "lazy/b": ("lazy:ReadB",)}

            def collect(self, run_ctx):
                return [make_entry(run_ctx, "lazy/a", "global", "lazy:ReadA")]

        by_key = {e.key: e for e in run_collectors(ctx, [HalfLazy()]).entries}
        assert by_key["lazy/a"].status is CollectionStatus.collected
        assert by_key["lazy/b"].error_code == "CollectorDidNotProduceKey"

    def test_regional_completeness_is_per_region(self, ctx):
        class Lazy(Collector):
            service = "lazy"
            scope = "regional"
            produces = {"lazy/a": ("lazy:ReadA",)}

            def collect(self, run_ctx):
                return []

        entries = run_collectors(ctx, [Lazy()]).entries
        assert sorted(e.region for e in entries) == ["eu-west-1", "us-east-1"]
        assert all(e.error_code == "CollectorDidNotProduceKey" for e in entries)


class TestContractEnforcement:
    def test_undeclared_key_raises(self, ctx):
        with pytest.raises(CollectorContractError, match="undeclared key"):
            run_collectors(ctx, [WrongKey()])

    def test_undeclared_action_raises(self, ctx):
        with pytest.raises(CollectorContractError, match="undeclared actions"):
            run_collectors(ctx, [WrongAction()])

    def test_duplicate_key_same_region_raises_at_yield(self, ctx):
        class Duplicate(Collector):
            service = "dup"
            scope = "global"
            produces = {"dup/a": ("dup:ReadA",)}

            def collect(self, run_ctx):
                return [
                    make_entry(run_ctx, "dup/a", "global", "dup:ReadA"),
                    make_entry(run_ctx, "dup/a", "global", "dup:ReadA"),
                ]

        with pytest.raises(CollectorContractError, match="twice for region"):
            run_collectors(ctx, [Duplicate()])

    def test_entry_from_foreign_region_raises(self, ctx):
        class WrongRegion(Collector):
            service = "wr"
            scope = "global"
            produces = {"wr/a": ("wr:ReadA",)}

            def collect(self, run_ctx):
                return [make_entry(run_ctx, "wr/a", "eu-west-1", "wr:ReadA")]

        with pytest.raises(CollectorContractError, match="during a 'global' run"):
            run_collectors(ctx, [WrongRegion()])

    def test_empty_action_list_raises_at_run_start(self, ctx):
        class NoActions(Collector):
            service = "na"
            scope = "global"
            produces = {"na/a": ()}

            def collect(self, run_ctx):
                return []

        with pytest.raises(CollectorContractError, match="no IAM actions"):
            run_collectors(ctx, [NoActions()])

    def test_valid_contract_passes(self, ctx):
        assert run_collectors(ctx, [OkGlobal(), OkRegional()]) is not None


class TestManifest:
    def test_timestamps_come_from_injected_clock(self):
        clock = stepping_clock(60)
        ctx = CollectionContext(
            session=None,
            account_id="123456789012",
            partition="aws",
            regions=("eu-west-1",),
            clock=clock,
        )
        snapshot = run_collectors(ctx, [OkRegional()])
        # clock order: started, entry collected_at, finished
        assert snapshot.manifest.started_at == FIXED_TIME
        assert snapshot.entries[0].collected_at == FIXED_TIME + timedelta(seconds=60)
        assert snapshot.manifest.finished_at == FIXED_TIME + timedelta(seconds=120)

    def test_manifest_metadata(self):
        snapshot = run_collectors(
            CollectionContext(
                session=None,
                account_id="123456789012",
                partition="aws-cn",
                regions=(),
                clock=lambda: FIXED_TIME,
            ),
            [OkGlobal()],
        )
        assert snapshot.manifest.account_id == "123456789012"
        assert snapshot.manifest.partition == "aws-cn"
        assert snapshot.manifest.regions == ()
        assert snapshot.manifest.drystone_version == drystone_version()


class TestSnapshotIntegration:
    def test_run_output_is_a_valid_evidence_snapshot(self, ctx):
        snapshot = run_collectors(ctx, [OkGlobal(), OkRegional(), Exploding()])
        assert isinstance(snapshot, EvidenceSnapshot)

    def test_save_and_load_round_trip(self, ctx, tmp_path):
        snapshot = run_collectors(ctx, [OkGlobal(), OkRegional()])
        # collected_at (fixed clock) equals manifest bounds: validation window holds.
        save_snapshot(snapshot, tmp_path / "snapshot")
        assert load_snapshot(tmp_path / "snapshot") == snapshot
