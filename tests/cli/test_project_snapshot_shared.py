"""Contracts for snapshot steps shared by the terminal and project-screen flows."""

from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.facts.inventory import InventoryProposal
from drystone.project.models import ProjectModel
from drystone.project.store import create_project, load_project

NOW = datetime(2026, 10, 8, 12, 30, tzinfo=UTC)
ACCOUNT = "123456789012"


def saved_project(tmp_path, *, regions=("us-east-1",)):
    project = ProjectModel(
        slug="example",
        name="Example",
        account_id=ACCOUNT,
        partition="aws",
        profile="audit",
        regions=regions,
        framework="none",
        created_at=NOW,
        last_opened_at=NOW,
    )
    create_project(project, base=tmp_path)
    return load_project(project.slug, base=tmp_path)


def proposal(*, incomplete_regions=()):
    return InventoryProposal(
        enabled_regions=("us-east-1", "us-west-2"),
        not_enabled_regions=("af-south-1",),
        active_regions=("us-west-2",),
        empty_regions=("us-east-1",),
        incomplete_regions=incomplete_regions,
        regional_counts={
            "us-east-1": {"inventory/ec2_instances": 0},
            "us-west-2": {"inventory/ec2_instances": 2},
        },
        non_default_regional_counts={"us-west-2": {"inventory/ec2_instances": 2}},
        global_counts={"inventory/s3_buckets": 3},
    )


def test_verify_project_account_returns_session_and_identity(monkeypatch, tmp_path):
    import drystone.cli.project_snapshot as snapshot

    project = saved_project(tmp_path)
    session = object()
    identity = SimpleNamespace(account_id=ACCOUNT, arn="arn:aws:iam::123456789012:user/auditor")
    monkeypatch.setattr(snapshot.actions, "resolve_identity", lambda value: identity)

    actual_session, actual_identity = snapshot.verify_project_account(
        lambda profile: session if profile == "audit" else None, project
    )

    assert actual_session is session
    assert actual_identity is identity


def test_verify_project_account_rejects_mismatched_identity(monkeypatch, tmp_path):
    from drystone.cli.project_snapshot import ProjectAccountMismatch, verify_project_account

    project = saved_project(tmp_path)
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.actions.resolve_identity",
        lambda _session: SimpleNamespace(account_id="999999999999", arn="arn:wrong"),
    )

    with pytest.raises(ProjectAccountMismatch) as raised:
        verify_project_account(lambda _profile: object(), project)
    assert (raised.value.expected, raised.value.actual) == (ACCOUNT, "999999999999")


def test_build_collection_context_uses_confirmed_regions_and_clock(tmp_path):
    from drystone.cli.project_snapshot import build_collection_context

    project = saved_project(tmp_path)
    session = object()
    identity = SimpleNamespace(partition="aws", arn="arn:aws:iam::123456789012:user/auditor")

    def clock():
        return NOW

    context = build_collection_context(project, session, identity, clock, ("us-west-2",))

    assert context.session is session
    assert context.account_id == ACCOUNT
    assert context.regions == ("us-west-2",)
    assert context.collected_by == identity.arn
    assert context.clock is clock


def test_inventory_summary_lines_include_non_default_default_incomplete_and_global():
    from drystone.cli.project_snapshot import inventory_summary_lines

    value = proposal(incomplete_regions=("eu-west-3",))
    assert inventory_summary_lines(value) == (
        "us-west-2: 2 EC2 instances",
        "1 regions with only AWS defaults: us-east-1",
        "Incomplete (could not look): eu-west-3",
        "Not enabled: 1",
        "Global: 3 S3 buckets",
    )


def test_inventory_region_detail_uses_the_shared_human_labels():
    from drystone.cli.project_snapshot import inventory_region_detail

    assert inventory_region_detail(proposal(), "us-west-2") == (
        "Inventory · us-west-2: 2 EC2 instances"
    )


def test_inventory_summary_marks_incomplete_global_counts():
    from drystone.cli.project_snapshot import inventory_summary_lines

    value = replace(
        proposal(),
        global_counts={
            "inventory/s3_buckets": 9,
            "inventory/cloudfront_distributions": None,
        },
    )

    assert inventory_summary_lines(value)[-1] == (
        "Global: 9 S3 buckets, CloudFront distributions: incomplete"
    )


def test_inventory_labels_render_each_key_singular_and_plural():
    from drystone.cli.project_snapshot import inventory_summary_lines
    from drystone.facts.labels import INVENTORY_LABELS

    elastic_ip = replace(proposal(), global_counts={"inventory/ec2_addresses": 1})
    assert inventory_summary_lines(elastic_ip)[-1] == "Global: 1 Elastic IP address"

    for key, label in INVENTORY_LABELS.items():
        for count, expected in ((1, label.singular), (2, label.plural)):
            value = replace(proposal(), global_counts={key: count})
            assert inventory_summary_lines(value)[-1] == f"Global: {count} {expected}"


def test_inventory_region_detail_marks_incomplete_counts():
    from drystone.cli.project_snapshot import inventory_region_detail

    value = replace(
        proposal(),
        regional_counts={
            "us-west-2": {
                "inventory/ec2_instances": 2,
                "inventory/ec2_addresses": None,
            }
        },
    )

    assert inventory_region_detail(value, "us-west-2") == (
        "Inventory · us-west-2: 2 EC2 instances, Elastic IP addresses: incomplete"
    )


def test_proposed_regions_combines_active_and_previous_enabled_once(tmp_path):
    from drystone.cli.project_snapshot import proposed_regions

    project = saved_project(tmp_path, regions=("us-east-1", "us-west-2", "us-east-1"))
    assert proposed_regions(project, proposal()) == ("us-west-2", "us-east-1")


def test_validate_region_selection_returns_disabled_regions(monkeypatch):
    from drystone.cli.project_snapshot import validate_region_selection

    monkeypatch.setattr(
        "drystone.cli.project_snapshot.actions.validate_regions_available",
        lambda regions, *_args: tuple(regions),
    )
    identity = SimpleNamespace(partition="aws")
    validated, disabled = validate_region_selection(
        object(), identity, proposal(), ("us-west-2", "af-south-1")
    )
    assert validated == ("us-west-2", "af-south-1")
    assert disabled == ("af-south-1",)


def test_validate_region_selection_rejects_an_empty_scope(monkeypatch):
    from drystone.cli.project_snapshot import validate_region_selection

    calls = []
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.actions.validate_regions_available",
        lambda regions, *_args: calls.append(tuple(regions)) or tuple(regions),
    )

    with pytest.raises(ValueError, match="at least one region is required"):
        validate_region_selection(object(), SimpleNamespace(partition="aws"), proposal(), ())

    assert calls == []


def test_record_scope_decision_saves_regions_and_exact_event(tmp_path):
    from drystone.cli.project_snapshot import record_scope_decision
    from drystone.logbook.store import read_logbook

    project = saved_project(tmp_path, regions=("us-east-1",))
    updated = record_scope_decision(
        project, ("us-west-2", "us-east-1"), ("us-west-2",), base=tmp_path
    )

    assert updated.regions == ("us-west-2",)
    assert [
        (entry.type, entry.text, entry.origin)
        for entry in read_logbook(tmp_path / "example").entries
    ] == [
        (
            "scope_decision",
            "Confirmed regions: us-west-2. Added: none. Removed: us-east-1.",
            "auditor",
        )
    ]


def test_load_snapshot_baseline_uses_shared_reader(tmp_path, monkeypatch):
    from drystone.cli.project_snapshot import load_snapshot_baseline

    view = object()
    monkeypatch.setattr("drystone.cli.project_snapshot.current_snapshot", lambda _directory: view)
    assert load_snapshot_baseline(tmp_path) is view


def test_calculate_snapshot_impact_uses_loaded_view(tmp_path, monkeypatch):
    from drystone.cli.project_snapshot import calculate_snapshot_impact

    view = object()
    impact = SimpleNamespace(point_count=2, phase_count=1)
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.snapshot_impact",
        lambda _directory, **kwargs: impact if kwargs["current_snapshot_view"] is view else None,
    )

    assert calculate_snapshot_impact(tmp_path, (), view) is impact


def test_take_inventory_snapshot_uses_inventory_kind_and_progress(monkeypatch, tmp_path):
    from drystone.cli.project_snapshot import take_inventory_snapshot

    calls = []
    progress = object()
    result = object()
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.take_snapshot",
        lambda *args, **kwargs: calls.append((args, kwargs)) or result,
    )
    context = object()

    assert take_inventory_snapshot(tmp_path, context, progress=progress) is result
    assert calls[0][0] == (tmp_path, context)
    assert calls[0][1] == {"kind": "inventory", "progress": progress}


def test_take_full_snapshot_uses_default_collectors_and_inventory_reference(monkeypatch, tmp_path):
    from drystone.cli.project_snapshot import take_full_snapshot

    calls = []
    collectors = (object(),)
    progress = object()
    result = object()
    monkeypatch.setattr("drystone.cli.project_snapshot.default_collectors", lambda: collectors)
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.take_snapshot",
        lambda *args, **kwargs: calls.append((args, kwargs)) or result,
    )
    context = object()

    assert take_full_snapshot(tmp_path, context, "inventory-1", progress=progress) is result
    assert calls[0][0] == (tmp_path, context)
    assert calls[0][1] == {
        "collectors": collectors,
        "kind": "full",
        "inventory_snapshot": "inventory-1",
        "progress": progress,
    }


def test_retry_snapshot_step_calls_complement_with_progress(monkeypatch, tmp_path):
    from drystone.cli.project_snapshot import retry_snapshot_step

    calls = []
    context = object()
    progress = object()
    result = object()
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.retry_snapshot",
        lambda *args, **kwargs: calls.append((args, kwargs)) or result,
    )

    assert retry_snapshot_step(tmp_path, "full-1", context, progress=progress) is result
    assert calls == [((tmp_path, "full-1", context), {"progress": progress, "pairs": None})]


def test_prepare_coverage_review_groups_inventory_lines_and_labels_them(monkeypatch):
    from drystone.cli.project_snapshot import prepare_coverage_review
    from drystone.project.coverage import CoverageLine

    line = CoverageLine(
        key="inventory/ec2_instances",
        region="us-west-2",
        status=CollectionStatus.access_denied,
        error_code="AccessDenied",
        error_message="not allowed",
        api_actions=("ec2:DescribeInstances",),
        affected_points=("4.2",),
        required_points=("4.2",),
        source_snapshot="inventory-1",
    )
    summary = SimpleNamespace(
        lines=(line,),
        totals={"not_collected": 1},
    )
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.summarize_coverage", lambda *_a, **_k: summary
    )

    review = prepare_coverage_review(object(), (), inventory_name="inventory-1")

    assert review.summary is summary
    assert len(review.groups) == 1
    assert any("(inventory; fix by taking a new snapshot)" in text for text in review.lines)
    assert any("4.2" in text for text in review.lines)


def test_coverage_groups_same_key_and_status_across_regions(monkeypatch):
    from drystone.cli.project_snapshot import prepare_coverage_review
    from drystone.project.coverage import CoverageLine

    regions = ("eu-west-1", "us-east-1", "us-west-2")
    lines = tuple(
        CoverageLine(
            key="inventory/ec2_instances",
            region=region,
            status=CollectionStatus.access_denied,
            error_code="AccessDenied",
            error_message=f"{region} could not be collected",
            api_actions=("ec2:DescribeInstances",),
            source_snapshot="inventory-001",
            affected_points=(),
            required_points=(),
        )
        for region in regions
    )
    summary = SimpleNamespace(lines=lines, totals={})
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.summarize_coverage", lambda *_a, **_k: summary
    )

    review = prepare_coverage_review(object(), ())

    grouped = [
        line
        for line in review.lines
        if "inventory/ec2_instances · access_denied · IAM actions:" in line
    ]
    assert len(grouped) == 1
    assert "3 regions: eu-west-1, us-east-1, us-west-2" in grouped[0]


def test_group_client_request_includes_all_three_regions_and_affected_points(monkeypatch):
    from drystone.cli.project_snapshot import (
        prepare_coverage_review,
        propose_coverage_client_request,
    )
    from drystone.project.coverage import CoverageLine

    regions = ("eu-west-1", "us-east-1", "us-west-2")
    lines = tuple(
        CoverageLine(
            key="ec2/instances",
            region=region,
            status=CollectionStatus.access_denied,
            error_code="AccessDenied",
            error_message=f"{region} could not be collected",
            api_actions=("ec2:DescribeInstances",),
            source_snapshot="inventory-001",
            affected_points=("1.3", "1.4"),
            required_points=("1.3",),
        )
        for region in regions
    )
    summary = SimpleNamespace(lines=lines, totals={})
    monkeypatch.setattr(
        "drystone.cli.project_snapshot.summarize_coverage", lambda *_a, **_k: summary
    )

    (group,) = prepare_coverage_review(object(), ()).groups
    proposal = propose_coverage_client_request(group)

    assert all(region in proposal["question"] for region in regions)
    assert {citation["region"] for citation in proposal["citations"]} == set(regions)
    assert proposal["unblocks"] == "1.3"
    assert "1.4" in proposal["why"]
    assert proposal["confirmed_by_auditor"] is True
