"""Read trails and their exclusions through the saved-project MCP interface (items 9.1, 9.2)."""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_backups_and_recovery import BUCKET, EAST, INVENTORY, WEST, listing, saved
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot

COVERAGE = "cloudtrail/management_event_coverage"
PROPERTIES = "cloudtrail/trail_properties"
DESCRIPTIONS = "cloudtrail/trail_log_groups"
ACTION = "cloudtrail:DescribeTrails"
MAIN = f"arn:aws:cloudtrail:{EAST}:123456789012:trail/example-main"
REGIONAL = f"arn:aws:cloudtrail:{WEST}:123456789012:trail/example-regional"
FOREIGN_BUCKET = "example-foreign-bucket-9"
PRIVATE = "synthetic-private-selector-name"
IP = "203.0.113.9"
EMAIL = "owner@example.org"


def start(tmp_path, language, rows, *, regions=(EAST, WEST)):
    project = make_project(language=language, regions=regions)
    directory = create_project(project, base=tmp_path)
    inventoried = [
        saved(
            INVENTORY,
            "global",
            [{"RegionName": region, "OptInStatus": "opt-in-not-required"} for region in regions],
            "ec2:DescribeRegions",
        ),
        saved(
            "inventory/s3_buckets", "global", listing(BUCKET, field="Name"), "s3:ListAllMyBuckets"
        ),
    ]
    stock = save_full_snapshot(
        directory, project, inventoried, kind="inventory", started_at=NOW - timedelta(days=1)
    )
    save_full_snapshot(directory, project, rows, inventory_snapshot=stock)
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **kwargs):
        return call_server_tool(server, name, **kwargs)

    tool("phase_start", phase_id=9)

    def read(**kwargs):
        return tool("phase_facts", **{"item_id": "9.1", "detail": True, **kwargs})

    return directory, tool, read


def proposals(directory):
    states = read_logbook(directory).findings().values()
    return [
        state.proposal for state in states if state.proposal and state.proposal.item_id == "9.1"
    ]


def main_trail(**overrides):
    row = {
        "TrailARN": MAIN,
        "HomeRegion": EAST,
        "IsMultiRegionTrail": True,
        "IsLogging": True,
        "IncludeGlobalServiceEvents": True,
        "EventSelectors": [
            {
                "ReadWriteType": "All",
                "IncludeManagementEvents": True,
                "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::x/"]}],
            }
        ],
        "AdvancedEventSelectors": [
            {
                "Name": PRIVATE,
                "FieldSelectors": [
                    {"Field": "eventCategory", "Equals": ["Management"]},
                    {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]},
                ],
            }
        ],
    }
    row.update(overrides)
    return row


def regional_trail(**overrides):
    row = {
        "TrailARN": REGIONAL,
        "HomeRegion": WEST,
        "IsMultiRegionTrail": False,
        "IsLogging": False,
        "IncludeGlobalServiceEvents": False,
        "EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}],
        "AdvancedEventSelectors": [],
    }
    row.update(overrides)
    return row


def properties(arn, region, **flags):
    row = {
        "TrailARN": arn,
        "HomeRegion": region,
        "IsMultiRegionTrail": flags.get("multi", False),
        "IsOrganizationTrail": flags.get("org", False),
        "LogFileValidationEnabled": True,
        "KmsEncrypted": True,
        "KmsKeyInAccount": True,
    }
    return row


def descriptions(arn, bucket):
    return {"TrailARN": arn, "S3BucketName": bucket}


def full_rows(*, main=None, regional=None, west_coverage_status="collected"):
    main = main or main_trail()
    regional = regional or regional_trail()
    return [
        saved(COVERAGE, EAST, [main], ACTION),
        saved(
            COVERAGE,
            WEST,
            [regional] if west_coverage_status == "collected" else None,
            ACTION,
            status=west_coverage_status,
        ),
        saved(PROPERTIES, EAST, [properties(MAIN, EAST, multi=True)], ACTION),
        saved(PROPERTIES, WEST, [properties(REGIONAL, WEST)], ACTION),
        saved(DESCRIPTIONS, EAST, [descriptions(MAIN, BUCKET)], ACTION),
        saved(DESCRIPTIONS, WEST, [descriptions(REGIONAL, FOREIGN_BUCKET)], ACTION),
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_lists_trails_with_scope_delivery_and_destination_class(tmp_path, language):
    _, _, read = start(tmp_path, language, full_rows())
    text = read() + read(page=2)
    assert "example-main" in text and "example-regional" in text
    assert "multi-region" in text.lower() or "multirregión" in text.lower()
    assert "stopped" in text.lower() or "detenida" in text.lower()
    assert "own bucket" in text.lower() or "bucket propio" in text.lower()
    assert "outside the inventory" in text.lower() or "fuera del inventario" in text.lower()
    assert FOREIGN_BUCKET not in text
    assert IP not in text and EMAIL not in text and PRIVATE not in text


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("multi, expected", [(True, 1), (False, 0)])
def test_9_1_organization_trail_counts_as_multi_region_only_by_its_property(
    tmp_path, language, multi, expected
):
    rows = full_rows()
    rows[2] = saved(PROPERTIES, EAST, [properties(MAIN, EAST, multi=multi, org=True)], ACTION)
    _, _, read = start(tmp_path, language, rows)
    text = read()
    label = "Multi-region" if language == "en" else "Multirregión"
    assert f"{label}: {expected} |" in text
    assert ("Organization (apart): 1" if language == "en" else "Organización (aparte): 1") in text
    assert "organization" in text.lower() or "organización" in text.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_no_multi_region_trail_proposes_high_finding_on_complete_evidence(tmp_path, language):
    rows = full_rows(main=main_trail(IsMultiRegionTrail=False))
    rows[2] = saved(PROPERTIES, EAST, [properties(MAIN, EAST)], ACTION)
    directory, _, read = start(tmp_path, language, rows)
    read()
    findings = proposals(directory)
    assert findings and all(entry.severity == "high" for entry in findings)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_stopped_multi_region_trail_proposes_high_finding(tmp_path, language):
    rows = full_rows(main=main_trail(IsLogging=False))
    directory, _, read = start(tmp_path, language, rows)
    read()
    findings = proposals(directory)
    assert findings and all(entry.severity == "high" for entry in findings)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_failed_region_is_a_limit_and_never_a_finding(tmp_path, language):
    rows = full_rows(main=main_trail(IsMultiRegionTrail=False), west_coverage_status="error")
    directory, _, read = start(tmp_path, language, rows)
    text = read()
    assert FOREIGN_BUCKET not in text
    assert not proposals(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_2_states_configuration_only_on_page_one_and_lists_exclusions(tmp_path, language):
    _, _, read = start(tmp_path, language, full_rows())
    text = read(item_id="9.2")
    assert "kms.amazonaws.com" in text
    assert "AWS::S3::Object" in text
    assert "not verified" in text.lower() or "no verificado" in text.lower()
    assert PRIVATE not in text and FOREIGN_BUCKET not in text and IP not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_region_filter_is_exact(tmp_path, language):
    _, _, read = start(tmp_path, language, full_rows())
    text = read(region=WEST) + read(region=WEST, page=2)
    assert "example-regional" in text and "example-main" not in text
