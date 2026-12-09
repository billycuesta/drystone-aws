"""Non-collected snapshot coverage and auditor-controlled follow-up."""

from datetime import UTC, datetime

import pytest

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.logbook.models import ClientRequest
from drystone.logbook.store import read_logbook
from drystone.phases.models import Phase
from drystone.phases.progress import ProgressError, close_phase, start_phase
from drystone.project.coverage import (
    block_affected_points,
    propose_client_request,
    summarize_coverage,
)


def phase():
    return Phase.model_validate(
        {
            "id": "phase-1",
            "number": 1,
            "title": "Inventory",
            "objective": "Inspect",
            "milestone": "Covered",
            "items": [
                {
                    "id": item_id,
                    "required": required,
                    "title": item_id,
                    "question": "What is present?",
                    "why_it_matters": "Coverage",
                    "evidence": [{"key": key}],
                }
                for item_id, required, key in [
                    ("1.1", False, "iam/users"),
                    ("1.2", True, "iam/users"),
                    ("1.3", True, "ec2/instances"),
                ]
            ],
        }
    )


def entry(key="iam/users", status=CollectionStatus.access_denied):
    return EvidenceEntry(
        key=key,
        region="global",
        status=status,
        data=None,
        api_calls=("iam:ListUsers",),
        error_code="AccessDenied" if status != CollectionStatus.service_disabled else None,
        error_message=(
            "Missing iam:ListUsers" if status != CollectionStatus.service_disabled else None
        ),
        collected_at=datetime.now(UTC),
    )


def test_summary_lists_required_points_before_optional_and_counts_statuses():
    phases = (phase(),)
    view = {
        ("iam/users", "global"): (entry(), "snapshot-1"),
        ("ec2/instances", "global"): (
            entry("ec2/instances", CollectionStatus.service_disabled),
            "snapshot-2",
        ),
    }
    summary = summarize_coverage(view, phases=phases)
    assert summary.totals == {"access_denied": 1, "service_disabled": 1, "error": 0}
    line = summary.lines[1]
    assert (line.key, line.region, line.status) == (
        "iam/users",
        "global",
        CollectionStatus.access_denied,
    )
    assert (line.error_code, line.error_message, line.api_actions, line.source_snapshot) == (
        "AccessDenied",
        "Missing iam:ListUsers",
        ("iam:ListUsers",),
        "snapshot-1",
    )
    assert line.affected_points == ("1.2", "1.1")


def test_summary_counts_errors_and_preserves_error_message():
    failed = entry(status=CollectionStatus.error)
    summary = summarize_coverage(
        {("iam/users", "global"): (failed, "snapshot-1")}, phases=(phase(),)
    )
    assert summary.totals["error"] == 1
    assert summary.lines[0].error_message == "Missing iam:ListUsers"


def test_summary_ignores_collected_entries_and_uses_packaged_catalog():
    collected = entry().model_copy(
        update={
            "status": CollectionStatus.collected,
            "data": {},
            "error_code": None,
            "error_message": None,
        }
    )
    assert summarize_coverage({("iam/users", "global"): (collected, "snap")}).lines == ()


def test_standalone_organization_facts_have_no_coverage_lines():
    collected = entry().model_copy(
        update={
            "status": CollectionStatus.collected,
            "data": {},
            "error_code": None,
            "error_message": None,
        }
    )
    view = {
        (key, "global"): (collected.model_copy(update={"key": key}), "snap")
        for key in (
            "organizations/organization",
            "organizations/effective_scps",
            "iam/organizations_features",
        )
    }
    assert summarize_coverage(view).lines == ()


def test_blocking_records_auditor_resolution_with_coverage_reason(tmp_path):
    phases = (phase(),)
    start_phase(tmp_path, "phase-1", phases=phases)
    line = summarize_coverage(
        {("iam/users", "global"): (entry(), "snapshot-1")}, phases=phases
    ).lines[0]
    written = block_affected_points(tmp_path, line, ["1.2"], phases=phases)
    assert len(written) == 1
    recorded = read_logbook(tmp_path).entries[-1]
    assert recorded == written[0]
    assert (recorded.type, recorded.resolution, recorded.origin, recorded.confirmed_by_auditor) == (
        "item_reviewed",
        "blocked",
        "auditor",
        True,
    )
    assert all(
        part in recorded.reason for part in ("iam/users", "global", "AccessDenied", "iam:ListUsers")
    )


def test_blocking_refuses_closed_phase_without_appending(tmp_path):
    phases = (phase(),)
    start_phase(tmp_path, "phase-1", phases=phases)
    for point in ("1.2", "1.3"):
        line = summarize_coverage(
            {
                ("iam/users", "global"): (entry(), "snapshot-1"),
                ("ec2/instances", "global"): (entry("ec2/instances"), "snapshot-1"),
            },
            phases=phases,
        ).lines[0 if point == "1.3" else 1]
        block_affected_points(tmp_path, line, [point], phases=phases)
    close_phase(tmp_path, "phase-1", phases=phases)
    before = read_logbook(tmp_path).entries
    with pytest.raises(ProgressError, match="not in progress"):
        block_affected_points(tmp_path, line, ["1.3"], phases=phases)
    assert read_logbook(tmp_path).entries == before


def test_blocking_rejects_point_not_affected_without_writing(tmp_path):
    line = summarize_coverage(
        {("iam/users", "global"): (entry(), "snapshot-1")}, phases=(phase(),)
    ).lines[0]
    with pytest.raises(ValueError, match="not affected"):
        block_affected_points(tmp_path, line, ["1.3"], phases=(phase(),))
    assert read_logbook(tmp_path).entries == ()


def test_group_client_request_names_and_cites_all_regions():
    from dataclasses import replace

    line = summarize_coverage(
        {("iam/users", "global"): (entry(), "snapshot-1")}, phases=(phase(),)
    ).lines[0]
    members = tuple(
        replace(line, region=region) for region in ("eu-west-1", "us-east-1", "us-west-2")
    )
    proposal = propose_client_request(members[0], "1.2", members=members)
    assert all(member.region in proposal["question"] for member in members)
    assert {citation["region"] for citation in proposal["citations"]} == {
        member.region for member in members
    }
    assert proposal["unblocks"] == "1.2"
    assert "1.1" in proposal["why"]


def test_client_request_rejects_unaffected_point():
    line = summarize_coverage(
        {("iam/users", "global"): (entry(), "snapshot-1")}, phases=(phase(),)
    ).lines[0]
    with pytest.raises(ValueError, match="not affected"):
        propose_client_request(line, "1.3")


def test_client_request_proposes_required_fields_without_writing(tmp_path):
    line = summarize_coverage(
        {("iam/users", "global"): (entry(), "snapshot-1")}, phases=(phase(),)
    ).lines[0]
    proposal = propose_client_request(line, "1.2")
    required = set(ClientRequest.model_fields) - {
        "id",
        "seq",
        "ts",
        "confirmed_by_auditor",
        "answering_models",
    }
    assert required <= proposal.keys()
    assert proposal["type"] == "client_request"
    assert proposal["origin"] == "agent_proposed"
    assert "confirmed_by_auditor" not in proposal
    assert proposal["origin_id"] == "1.2"
    assert proposal["citations"] == [
        {"snapshot": "snapshot-1", "key": "iam/users", "region": "global"}
    ]
    assert "iam:ListUsers" in proposal["question"]
    assert "iam/users" in proposal["why"]
    assert "1.2" in proposal["unblocks"]
    assert read_logbook(tmp_path).entries == ()
