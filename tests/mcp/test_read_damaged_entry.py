"""Regression tests for reads over a damaged evidence entry and for the names notice.

Found in the integration run: name withholding loaded the whole current snapshot, so one damaged
or misplaced entry failed the request with "Internal server error".
"""

import pytest

from drystone.mcp.reading import _current_names
from drystone.project.snapshots import current_snapshot
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    call_tool,
    entry,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_workload_roles import REGION, authorization, role_detail

EC2_INSTANCES = "ec2/instances"


def _damage(directory, snapshot, key, region):
    service, resource = key.split("/")
    path = directory / "snapshots" / snapshot / "evidence" / service / resource / f"{region}.json"
    path.write_text("{")


def _saved_with_damaged_entry(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    role = role_detail(role_arn="arn:aws:iam::123456789012:role/svc-deploy")
    full = save_full_snapshot(
        directory,
        project,
        [authorization(role), entry(EC2_INSTANCES, REGION, {"count": 0, "resources": []})],
    )
    _damage(directory, full, EC2_INSTANCES, REGION)
    return project, directory


def test_name_collection_skips_a_damaged_entry_and_keeps_the_others(tmp_path):
    _, directory = _saved_with_damaged_entry(tmp_path)
    with pytest.raises(ValueError):
        current_snapshot(directory)  # the strict loader still refuses the damaged snapshot

    names = _current_names(directory)

    assert "svc-deploy" in names


def test_phase_read_is_answered_when_an_unrelated_entry_is_damaged(tmp_path):
    project, _ = _saved_with_damaged_entry(tmp_path)
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")

    # Before the fix the name-withholding middleware raised here: "Internal server error".
    output = call_tool(tmp_path, project.slug, "phase_facts", item_id="5.7")

    assert output.startswith("Page 1 of") and "Item 5.7" in output
