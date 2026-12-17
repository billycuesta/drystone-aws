"""Block A polish (ticket 12): item reads for the independent review of block A (9.1 to 9.4).

Saved-project MCP reads in English and Spanish, the same seams as the item tests they extend.
"""

import pytest

from drystone.logbook.store import read_logbook
from tests.mcp.test_backups_and_recovery import BUCKET, BUCKET_SETTINGS, EAST, WEST, declare, saved
from tests.mcp.test_log_trails import (
    ACTION,
    COVERAGE,
    DESCRIPTIONS,
    EMAIL,
    FOREIGN_BUCKET,
    IP,
    MAIN,
    PRIVATE,
    PROPERTIES,
    REGIONAL,
    descriptions,
    full_rows,
    main_trail,
    properties,
    proposals,
    regional_trail,
)
from tests.mcp.test_log_trails import start as trails_start
from tests.mcp.test_sensitivity_declarations import identity
from tests.mcp.test_trail_retention import FLOW_LOGS, LOG_GROUP, WHOLE_30, retention_findings
from tests.mcp.test_trail_retention import rows as retention_rows
from tests.mcp.test_trail_retention import start as retention_start

LOGS = "logs/log_group_retention"
ORG_SHADOW = "arn:aws:cloudtrail:{region}:999999999999:trail/org-shadow"
FOREIGN_ACCOUNT = "999999999999"


def covered_rows(*, west_logging=True):
    return [
        saved(COVERAGE, EAST, [main_trail(IsMultiRegionTrail=False)], ACTION),
        saved(COVERAGE, WEST, [regional_trail(IsLogging=west_logging)], ACTION),
        saved(PROPERTIES, EAST, [properties(MAIN, EAST)], ACTION),
        saved(PROPERTIES, WEST, [properties(REGIONAL, WEST)], ACTION),
        saved(DESCRIPTIONS, EAST, [descriptions(MAIN, BUCKET)], ACTION),
        saved(DESCRIPTIONS, WEST, [descriptions(REGIONAL, BUCKET)], ACTION),
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_legacy_capture_without_trail_properties_is_a_limit_and_no_finding(tmp_path, language):
    legacy = [row for row in full_rows() if row.key != PROPERTIES]
    directory, _, read = trails_start(tmp_path, language, legacy)
    assert PROPERTIES in read()
    assert not proposals(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_es_and_en_pages_of_9_1_to_9_3_never_show_email_ip_or_foreign_bucket(tmp_path, language):
    leak = f"{EMAIL} {IP}"
    selectors = [
        {
            "Name": leak,
            "FieldSelectors": [{"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]}],
        }
    ]
    rows = full_rows(main=main_trail(AdvancedEventSelectors=selectors))
    _, _, read = trails_start(tmp_path, language, rows)
    for item_id in ("9.1", "9.2", "9.3"):
        text = read(item_id=item_id) + read(item_id=item_id, page=2)
        assert EMAIL not in text and IP not in text and FOREIGN_BUCKET not in text
        assert PRIVATE not in text and FOREIGN_ACCOUNT not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_regions_covered_by_their_own_logging_trails_propose_no_all_region_finding(
    tmp_path, language
):
    directory, _, read = trails_start(tmp_path, language, covered_rows())
    read()
    assert not proposals(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_region_without_a_logging_trail_still_proposes_no_all_region_finding(
    tmp_path, language
):
    directory, _, read = trails_start(tmp_path, language, covered_rows(west_logging=False))
    read()
    (finding,) = proposals(directory)
    assert finding.category == "trail_no_all_region"


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_1_foreign_trail_is_listed_by_name_without_its_account_id(tmp_path, language):
    arn = ORG_SHADOW.format(region=EAST)
    rows = [
        saved(
            COVERAGE,
            EAST,
            [
                {
                    "TrailName": "org-shadow",
                    "HomeRegion": EAST,
                    "IsLogging": True,
                    "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}],
                    "AdvancedEventSelectors": [],
                }
            ],
            ACTION,
        ),
        saved(
            PROPERTIES,
            EAST,
            [
                {
                    "TrailName": "org-shadow",
                    "HomeRegion": EAST,
                    "IsMultiRegionTrail": True,
                    "IsOrganizationTrail": True,
                }
            ],
            ACTION,
        ),
        saved(DESCRIPTIONS, EAST, [{"TrailName": "org-shadow", "S3BucketName": None}], ACTION),
    ]
    directory, _, read = trails_start(tmp_path, language, rows)
    text = read() + read(page=2)
    assert "org-shadow" in text and FOREIGN_ACCOUNT not in text and arn not in text
    assert not proposals(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_2_read_write_outside_the_closed_list_is_shown_as_unknown(tmp_path, language):
    selectors = [{"ReadWriteType": "Sometimes", "IncludeManagementEvents": True}]
    rows = full_rows(main=main_trail(EventSelectors=selectors))
    _, _, read = trails_start(tmp_path, language, rows)
    text = read(item_id="9.2") + read(item_id="9.2", page=2)
    assert "Sometimes" not in text
    assert "unknown" in text.lower() or "desconocid" in text.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_missing_lifecycle_and_flow_log_evidence_are_limits_not_trail_unknowns(
    tmp_path, language
):
    kept = [
        row
        for row in retention_rows(rules=[WHOLE_30], logs=None)
        if row.key not in (BUCKET_SETTINGS, FLOW_LOGS)
    ]
    _, _, read = retention_start(tmp_path, language, kept)
    text = read()
    assert BUCKET_SETTINGS in text and FLOW_LOGS in text
    assert "trails there are unknown" not in text.lower()
    assert "trayectorias allí son desconocidas" not in text.lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_flow_log_to_an_own_log_group_shows_that_group_retention(tmp_path, language):
    flow = {
        "FlowLogId": "fl-example-1",
        "DestinationType": "cloud-watch-logs",
        "Active": True,
        "LogGroupName": LOG_GROUP,
    }
    rows = retention_rows(rules=[], logs=None, retention=30, flow_logs=[flow])
    directory, _, read = retention_start(tmp_path, language, rows)
    text = read(detail=True) + read(page=2, detail=True)
    assert LOG_GROUP in text and "30" in text
    assert "fl-example-1" not in text
    assert not retention_findings(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_4_a_7_10_bucket_finding_does_not_hide_a_log_group_with_the_same_name(tmp_path, language):
    group_arn = f"arn:aws:logs:{EAST}:123456789012:log-group:{BUCKET}:*"
    rows = [
        saved(LOGS, EAST, [{"LogGroupName": BUCKET, "RetentionDays": 30}], "logs:DescribeLogGroups")
        if row.key == LOGS
        else row
        for row in retention_rows(rules=[], bucket=None, logs=group_arn)
    ]
    directory, tool, read = retention_start(tmp_path, language, rows)
    declare(directory, language, identity("s3_bucket", EAST, BUCKET), "yes", index="bucket")
    tool("phase_facts", detail=True, item_id="7.10")
    read()
    seven = [
        state.proposal
        for state in read_logbook(directory).findings().values()
        if state.proposal and state.proposal.item_id == "7.10"
    ]
    assert len(seven) == 1
    (finding,) = retention_findings(directory)
    assert finding.category == "trail_retention_short"
