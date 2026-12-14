"""Read trail store protection through the saved-project MCP interface (item 9.3)."""

import pytest

from drystone.logbook.store import read_logbook
from tests.mcp.test_backups_and_recovery import BUCKET, saved
from tests.mcp.test_log_trails import (
    ACTION,
    COVERAGE,
    DESCRIPTIONS,
    EAST,
    EMAIL,
    FOREIGN_BUCKET,
    IP,
    MAIN,
    PROPERTIES,
    REGIONAL,
    WEST,
    main_trail,
    regional_trail,
    start,
)

TRAIL_BUCKETS = "s3/trail_destinations"


def prop(arn, region, *, validation=True, multi=False):
    return {
        "TrailARN": arn,
        "HomeRegion": region,
        "IsMultiRegionTrail": multi,
        "IsOrganizationTrail": False,
        "LogFileValidationEnabled": validation,
        "KmsEncrypted": True,
        "KmsKeyInAccount": True,
    }


def bucket_row(*, object_lock=False, mfa=False):
    versioning = {"status": "readable", "Status": "Enabled"}
    if mfa:
        versioning["MFADelete"] = "Enabled"
    lock = (
        {"status": "readable", "ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}
        if object_lock
        else {"status": "verified absence"}
    )
    return {
        "bucket": BUCKET,
        "region": EAST,
        "status": "readable",
        "location": {"status": "readable"},
        "policy": {"status": "verified absence"},
        "versioning": versioning,
        "object_lock": lock,
    }


def protection_rows(
    *,
    validation=True,
    object_lock=False,
    mfa=False,
    west_status="collected",
    regional_bucket=FOREIGN_BUCKET,
):
    return [
        saved(COVERAGE, EAST, [main_trail()], ACTION),
        saved(
            COVERAGE,
            WEST,
            [regional_trail()] if west_status == "collected" else None,
            ACTION,
            status=west_status,
        ),
        saved(PROPERTIES, EAST, [prop(MAIN, EAST, validation=validation, multi=True)], ACTION),
        saved(PROPERTIES, WEST, [prop(REGIONAL, WEST, validation=validation)], ACTION),
        saved(DESCRIPTIONS, EAST, [{"TrailARN": MAIN, "S3BucketName": BUCKET}], ACTION),
        saved(
            DESCRIPTIONS, WEST, [{"TrailARN": REGIONAL, "S3BucketName": regional_bucket}], ACTION
        ),
        saved(
            TRAIL_BUCKETS,
            "global",
            [bucket_row(object_lock=object_lock, mfa=mfa)],
            "s3:GetBucketVersioning",
        ),
    ]


def proposals(directory):
    return [
        state.proposal
        for state in read_logbook(directory).findings().values()
        if state.proposal and state.proposal.item_id == "9.3"
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_3_shows_integrity_encryption_and_bucket_protection_per_trail(tmp_path, language):
    _, _, read = start(tmp_path, language, protection_rows(object_lock=True))
    text = read(item_id="9.3") + read(item_id="9.3", page=2)
    assert "example-main" in text and "example-regional" in text
    assert "Object Lock" in text
    assert FOREIGN_BUCKET not in text
    assert IP not in text and EMAIL not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_3_no_integrity_and_no_deletion_protection_proposes_one_medium_finding(
    tmp_path, language
):
    directory, _, read = start(tmp_path, language, protection_rows(validation=False))
    read(item_id="9.3")
    findings = proposals(directory)
    assert len(findings) == 1
    (finding,) = findings
    assert (finding.severity, finding.category, finding.item_id) == (
        "medium",
        "trail_store_unprotected",
        "9.3",
    )
    assert "example-main" in finding.description
    assert FOREIGN_BUCKET not in finding.description


@pytest.mark.parametrize(
    "flags",
    [
        {"validation": True, "object_lock": False, "mfa": False},
        {"validation": False, "object_lock": True, "mfa": False},
        {"validation": False, "object_lock": False, "mfa": True},
    ],
)
@pytest.mark.parametrize("language", ["en", "es"])
def test_9_3_integrity_or_bucket_protection_prevents_the_finding(tmp_path, language, flags):
    directory, _, read = start(tmp_path, language, protection_rows(**flags))
    read(item_id="9.3")
    assert not proposals(directory)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_3_foreign_bucket_is_a_limit_never_a_finding(tmp_path, language):
    directory, _, read = start(
        tmp_path, language, protection_rows(validation=False, object_lock=False)
    )
    text = read(item_id="9.3")
    assert "outside the inventory" in text.lower() or "fuera del inventario" in text.lower()
    assert all("example-regional" not in f.description for f in proposals(directory))
    assert FOREIGN_BUCKET not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_3_failed_region_is_a_limit_and_never_a_finding(tmp_path, language):
    directory, _, read = start(
        tmp_path, language, protection_rows(validation=False, west_status="error")
    )
    text = read(item_id="9.3")
    assert FOREIGN_BUCKET not in text
    assert not proposals(directory)
