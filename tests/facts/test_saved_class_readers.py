"""Saved classes and legacy names read by item 9.4 and phase 5 trail destinations.

Synthetic fixtures only. A saved class shows its class and never a name; a snapshot saved
before the change, with names, reads as before.
"""

from types import SimpleNamespace

from drystone.audit.log_retention_archive import ACTION, LOG_GROUPS
from drystone.audit.store_settings_archive import BUCKETS
from drystone.facts import log_trails as trails
from drystone.facts.iam.trail_destinations import TrailDestinationSources, trail_destinations
from drystone.facts.log_retention_trails import LIFECYCLE_ACTION, trail_retention_review
from drystone.project.snapshots import RegionalCaptureEvidence

ACCOUNT = "123456789012"
FOREIGN = "999999999988"
EAST = "us-east-1"
OWN_BUCKET = "example-own-archive"
FOREIGN_BUCKET = "example-foreign-archive"
OWN_KEY = f"arn:aws:kms:{EAST}:{ACCOUNT}:key/own-key"
FOREIGN_KEY = f"arn:aws:kms:{EAST}:{FOREIGN}:key/foreign-key"
ARN = f"arn:aws:cloudtrail:{EAST}:{ACCOUNT}:trail/example-own"
OWN_GROUP_ARN = f"arn:aws:logs:{EAST}:{ACCOUNT}:log-group:example-own:*"
FOREIGN_GROUP_ARN = f"arn:aws:logs:{EAST}:{FOREIGN}:log-group:example-foreign:*"
COVERAGE = [{"TrailARN": ARN, "HomeRegion": EAST, "IsLogging": True, "EventSelectors": []}]
PROPERTIES = [{"TrailARN": ARN, "IsMultiRegionTrail": True}]
INVENTORY = [{"Name": OWN_BUCKET}]


def src(region, status, rows, snapshot="snap", api_calls=()):
    return RegionalCaptureEvidence(
        region, status, SimpleNamespace(data=rows, api_calls=api_calls), snapshot=snapshot
    )


def review_sources(descriptions):
    return {
        (trails.COVERAGE, EAST): src(EAST, "collected", COVERAGE),
        (trails.PROPERTIES, EAST): src(EAST, "collected", PROPERTIES),
        (trails.DESCRIPTIONS, EAST): src(EAST, "collected", descriptions),
        (trails.INVENTORY_BUCKETS, "global"): src("global", "collected", INVENTORY),
    }


def retention_for(descriptions):
    sources = review_sources(descriptions)
    review = trails.trail_review([EAST], sources)
    # Empty bucket and log-group settings: no destination is judged from them here.
    sources[(BUCKETS, "global")] = src("global", "collected", [], api_calls=(LIFECYCLE_ACTION,))
    sources[(LOG_GROUPS, EAST)] = src(EAST, "collected", [], api_calls=(ACTION,))
    return trail_retention_review(review, sources, [EAST])


def kinds(result):
    (row,) = result.rows
    return [destination.kind for destination in row.destinations]


def test_9_4_foreign_log_group_and_bucket_class_show_as_outside_without_names():
    result = retention_for(
        [
            {
                "TrailARN": ARN,
                "CloudWatchLogsLogGroupInAccount": False,
                "S3BucketClass": "outside_inventory",
            }
        ]
    )
    assert kinds(result) == ["outside", "outside"]
    assert FOREIGN_GROUP_ARN not in repr(result) and FOREIGN_BUCKET not in repr(result)


def test_9_4_unknown_bucket_class_shows_as_unknown_and_keeps_own_group():
    result = retention_for(
        [{"TrailARN": ARN, "CloudWatchLogsLogGroupArn": OWN_GROUP_ARN, "S3BucketClass": "unknown"}]
    )
    assert kinds(result) == ["unknown", "log_group"]
    assert OWN_GROUP_ARN not in repr(result.rows[0].destinations[0])


def test_9_4_legacy_snapshot_with_names_reads_as_before():
    result = retention_for(
        [
            {
                "TrailARN": ARN,
                "CloudWatchLogsLogGroupArn": FOREIGN_GROUP_ARN,
                "S3BucketName": FOREIGN_BUCKET,
            }
        ]
    )
    # A foreign name is judged by the inventory ("outside"); a foreign group has no rows.
    assert kinds(result) == ["outside", "log_group"]
    assert result.rows[0].destinations[1].days is None


def _phase5(rows):
    capture = src(EAST, "collected", rows, snapshot="snap")
    result = trail_destinations(
        TrailDestinationSources(trails=(capture,), buckets=None, keys=()),
        account_id=ACCOUNT,
        partition="aws",
    )
    (trail,) = result["trails"]
    return result, trail


def test_phase5_saved_bucket_and_kms_classes_show_class_and_no_name():
    result, trail = _phase5(
        [
            {
                "TrailARN": ARN,
                "S3BucketClass": "outside_inventory",
                "KmsKeyInAccount": False,
                "IsMultiRegionTrail": True,
            }
        ]
    )
    assert trail["bucket"] is None
    assert trail["bucket_status"] == "outside_inventory"
    assert trail["key"] is None
    assert trail["key_status"] == "outside_account"
    assert result["buckets"] == [] and result["keys"] == []
    assert FOREIGN_BUCKET not in repr(result) and FOREIGN_KEY not in repr(result)


def test_phase5_unknown_bucket_class_is_shown_as_unknown():
    _, trail = _phase5([{"TrailARN": ARN, "S3BucketClass": "unknown"}])
    assert trail["bucket"] is None and trail["bucket_status"] == "unknown"


def test_phase5_legacy_snapshot_with_names_reads_as_before():
    result, trail = _phase5([{"TrailARN": ARN, "S3BucketName": OWN_BUCKET, "KmsKeyId": OWN_KEY}])
    assert trail["bucket"] == OWN_BUCKET and trail["bucket_status"] == "readable"
    assert trail["key"] == OWN_KEY and trail["key_status"] == "readable"
    assert [bucket["bucket"] for bucket in result["buckets"]] == [OWN_BUCKET]


def test_listing_failure_is_a_declared_gap_for_9_1_and_9_4():
    descriptions = [
        {
            "TrailARN": ARN,
            "S3BucketClass": "unknown",
            "BucketListingCode": "AccessDenied",
        }
    ]
    sources = review_sources(descriptions)
    review = trails.trail_review([EAST], sources)
    assert review.complete is False
    assert (trails.DESCRIPTIONS, EAST, "access_denied") in review.gaps
    result = retention_for(descriptions)
    assert (trails.DESCRIPTIONS, EAST, "access_denied") in result.gaps
    assert kinds(result) == ["unknown"]


def test_listing_failure_other_code_is_an_error_gap():
    review = trails.trail_review(
        [EAST],
        review_sources(
            [{"TrailARN": ARN, "S3BucketClass": "unknown", "BucketListingCode": "Throttling"}]
        ),
    )
    assert (trails.DESCRIPTIONS, EAST, "error") in review.gaps


def test_phase5_listing_failure_is_reported_as_a_limit_code():
    result, trail = _phase5(
        [{"TrailARN": ARN, "S3BucketClass": "unknown", "BucketListingCode": "AccessDenied"}]
    )
    assert trail["bucket_status"] == "unknown"
    assert result["bucket_listing"] == ["AccessDenied"]
