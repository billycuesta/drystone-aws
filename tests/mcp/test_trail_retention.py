"""Read trail destination retention through the saved-project MCP interface (item 9.4)."""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_backups_and_recovery import (
    BUCKET,
    BUCKET_SETTINGS,
    EAST,
    declare,
    saved,
    stores,
)
from tests.mcp.test_log_trails import (
    ACTION,
    COVERAGE,
    DESCRIPTIONS,
    EMAIL,
    FOREIGN_BUCKET,
    IP,
    MAIN,
    PROPERTIES,
)
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot
from tests.mcp.test_sensitivity_declarations import identity

LOGS = "logs/log_group_retention"
FLOW_LOGS = "ec2/flow_logs"
LOG_GROUP = "example-trail-logs"
MAIN_LOGS = f"arn:aws:logs:{EAST}:123456789012:log-group:{LOG_GROUP}:*"


def start(tmp_path, language, rows):
    project = make_project(language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    stock = save_full_snapshot(
        directory, project, stores(), kind="inventory", started_at=NOW - timedelta(days=1)
    )
    save_full_snapshot(directory, project, rows, inventory_snapshot=stock)
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **kwargs):
        return call_server_tool(server, name, **kwargs)

    tool("phase_start", phase_id=7)
    tool("phase_start", phase_id=9)

    def read(**kwargs):
        return tool("phase_facts", **{"item_id": "9.4", **kwargs})

    return directory, tool, read


def trail(bucket=BUCKET, logs=None):
    return {
        "TrailARN": MAIN,
        "HomeRegion": EAST,
        "IsMultiRegionTrail": True,
        "IsLogging": True,
        "IncludeGlobalServiceEvents": True,
        "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}],
        "AdvancedEventSelectors": [],
    }


def rows(*, rules=(), bucket=BUCKET, logs=None, retention=30, flow_logs=()):
    descriptions = {"TrailARN": MAIN, "S3BucketName": bucket, "CloudWatchLogsLogGroupArn": logs}
    return [
        saved(COVERAGE, EAST, [trail()], ACTION),
        saved(
            PROPERTIES,
            EAST,
            [
                {
                    "TrailARN": MAIN,
                    "HomeRegion": EAST,
                    "IsMultiRegionTrail": True,
                    "IsOrganizationTrail": False,
                    "LogFileValidationEnabled": True,
                    "KmsEncrypted": True,
                    "KmsKeyInAccount": True,
                }
            ],
            ACTION,
        ),
        saved(DESCRIPTIONS, EAST, [descriptions], ACTION),
        saved(
            BUCKET_SETTINGS,
            "global",
            [{"Bucket": BUCKET, "Region": EAST, "Lifecycle": list(rules)}],
            "s3:GetLifecycleConfiguration",
        ),
        saved(
            LOGS,
            EAST,
            [{"LogGroupName": LOG_GROUP, "RetentionDays": retention}],
            "logs:DescribeLogGroups",
        ),
        saved(FLOW_LOGS, EAST, list(flow_logs), "ec2:DescribeFlowLogs"),
    ]


def retention_findings(directory, item_id="9.4"):
    return [
        state.proposal
        for state in read_logbook(directory).findings().values()
        if state.proposal and state.proposal.item_id == item_id
    ]


WHOLE_30 = {"Status": "Enabled", "Scope": "whole_bucket", "ExpiryDays": 30}


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_single_bucket_with_short_expiry_proposes_one_low_finding(tmp_path, language):
    directory, _, read = start(tmp_path, language, rows(rules=[WHOLE_30], logs=None))
    text = read() + read(page=2)
    assert "30" in text
    (finding,) = retention_findings(directory)
    assert (finding.severity, finding.category) == ("low", "trail_retention_short")


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_bucket_without_expiry_plus_cloudwatch_group_is_not_the_only_durable_copy(
    tmp_path, language
):
    directory, _, read = start(tmp_path, language, rows(rules=[], logs=MAIN_LOGS))
    text = read() + read(page=2)
    assert "never" in text.lower() or "nunca" in text.lower()
    assert "30" in text
    assert not retention_findings(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_single_cloudwatch_group_with_short_retention_proposes_low(tmp_path, language):
    directory, _, read = start(tmp_path, language, rows(bucket=None, logs=MAIN_LOGS, retention=30))
    read()
    (finding,) = retention_findings(directory)
    assert (finding.severity, finding.category) == ("low", "trail_retention_short")


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_ninety_days_is_not_under_the_threshold(tmp_path, language):
    directory, _, read = start(tmp_path, language, rows(bucket=None, logs=MAIN_LOGS, retention=90))
    read()
    assert not retention_findings(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_flow_log_expiry_is_a_declared_limit_on_page_one(tmp_path, language):
    flow = {"FlowLogId": "fl-example-1", "DestinationType": "cloud-watch-logs", "Active": True}
    _, _, read = start(tmp_path, language, rows(rules=[], logs=None, flow_logs=[flow]))
    text = read()
    assert "not linked" in text.lower() or "no está vinculada" in text.lower()
    assert "fl-example-1" not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_foreign_bucket_is_outside_the_inventory_and_never_named(tmp_path, language):
    directory, _, read = start(tmp_path, language, rows(bucket=FOREIGN_BUCKET, logs=None))
    text = read()
    assert "outside the inventory" in text.lower() or "fuera del inventario" in text.lower()
    assert FOREIGN_BUCKET not in text
    assert not retention_findings(directory)
    assert IP not in text and EMAIL not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_does_not_duplicate_a_7_10_finding_for_the_same_bucket(tmp_path, language):
    directory, tool, read = start(tmp_path, language, rows(rules=[], logs=None))
    declare(directory, language, identity("s3_bucket", EAST, BUCKET), "yes", index="bucket")
    tool("phase_facts", item_id="7.10")
    read()
    states = read_logbook(directory).findings().values()
    seven = [s.proposal for s in states if s.proposal and s.proposal.item_id == "7.10"]
    assert len(seven) == 1 and seven[0].severity == "low"
    assert not retention_findings(directory)
