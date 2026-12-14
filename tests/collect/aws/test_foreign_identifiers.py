"""Ticket 17: no foreign identifier reaches saved evidence or raw records.

Covers CloudTrail and Organizations.

Synthetic fixtures only. The management account id is the one identifier that may be saved.
"""

import gzip
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from types import SimpleNamespace

import boto3
import pytest
from botocore.stub import Stubber

from drystone.audit.phase9_archive import Phase9Archive
from drystone.collect.aws.cloudtrail import CloudTrailCollector
from drystone.collect.aws.organizations import OrganizationsCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus
from drystone.facts.log_trails import COVERAGE, DESCRIPTIONS, PROPERTIES, trail_review
from drystone.project.snapshots import RegionalCaptureEvidence, take_snapshot

ACCOUNT = "123456789012"
FOREIGN = "999999999988"
MANAGEMENT = "210987654321"
EAST = "us-east-1"
OWN_BUCKET = "example-own-archive"
FOREIGN_BUCKET = "example-foreign-archive"
OWN_TRAIL = f"arn:aws:cloudtrail:{EAST}:{ACCOUNT}:trail/example-own"
FOREIGN_TRAIL = f"arn:aws:cloudtrail:{EAST}:{FOREIGN}:trail/example-org"
OWN_GROUP = f"arn:aws:logs:{EAST}:{ACCOUNT}:log-group:example-trail:*"
FOREIGN_GROUP = f"arn:aws:logs:{EAST}:{FOREIGN}:log-group:example-foreign:*"
OWN_KEY = f"arn:aws:kms:{EAST}:{ACCOUNT}:key/own-key"
FOREIGN_KEY = f"arn:aws:kms:{EAST}:{FOREIGN}:key/foreign-key"
OWN_SELECTOR = f"arn:aws:s3:::{OWN_BUCKET}/"
FOREIGN_SELECTOR = f"arn:aws:s3:::{FOREIGN_BUCKET}/"
FOREIGN_FUNCTION = f"arn:aws:lambda:{EAST}:{FOREIGN}:function:example-fn"
EMAIL = "example-owner@example.org"
MANAGEMENT_ARN = f"arn:aws:organizations::{MANAGEMENT}:account/o-example/{MANAGEMENT}"
NOW = datetime(2025, 1, 1, tzinfo=UTC)
FORBIDDEN = (FOREIGN, FOREIGN_BUCKET, "foreign-key", "example-foreign", FOREIGN_FUNCTION, EMAIL)


class Session:
    """Routes each service to one stubbed client; the recorder hooks it per call."""

    def __init__(self, clients):
        self.clients = clients

    def client(self, *, service_name, region_name, **kwargs):
        return self.clients[service_name]


def clients():
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    return {
        name: session.client(name, region_name=EAST)
        for name in ("cloudtrail", "s3", "organizations")
    }


def context(aws):
    return CollectionContext(
        session=Session(aws), account_id=ACCOUNT, regions=(EAST,), clock=lambda: NOW
    )


def trail_stubs(cloudtrail):
    own = {"TrailARN": OWN_TRAIL, "HomeRegion": EAST, "IsMultiRegionTrail": True}
    foreign = {"TrailARN": FOREIGN_TRAIL, "HomeRegion": EAST, "IsOrganizationTrail": True}
    cloudtrail.add_response(
        "describe_trails",
        {
            "trailList": [
                {
                    **own,
                    "CloudWatchLogsLogGroupArn": OWN_GROUP,
                    "S3BucketName": OWN_BUCKET,
                    "KmsKeyId": OWN_KEY,
                    "Name": "example-own",
                },
                {
                    **foreign,
                    "CloudWatchLogsLogGroupArn": FOREIGN_GROUP,
                    "S3BucketName": FOREIGN_BUCKET,
                    "KmsKeyId": FOREIGN_KEY,
                    "Name": "example-org",
                },
            ]
        },
        {"includeShadowTrails": True},
    )
    # The collector reads each trail in turn: status, then selectors.
    cloudtrail.add_response("get_trail_status", {"IsLogging": True}, {"Name": OWN_TRAIL})
    cloudtrail.add_response(
        "get_event_selectors",
        {
            "EventSelectors": [
                {
                    "ReadWriteType": "All",
                    "IncludeManagementEvents": True,
                    "DataResources": [
                        {"Type": "AWS::S3::Object", "Values": [OWN_SELECTOR, FOREIGN_SELECTOR]}
                    ],
                }
            ]
        },
        {"TrailName": OWN_TRAIL},
    )
    cloudtrail.add_response("get_trail_status", {"IsLogging": True}, {"Name": FOREIGN_TRAIL})
    cloudtrail.add_response(
        "get_event_selectors",
        {
            "AdvancedEventSelectors": [
                {
                    # Free text naming a foreign bucket: the selector name is never saved.
                    "Name": f"audit {FOREIGN_BUCKET}",
                    "FieldSelectors": [
                        {
                            "Field": "resources.ARN",
                            "Equals": [FOREIGN_SELECTOR, FOREIGN_FUNCTION],
                        },
                        {"Field": "eventSource", "Equals": [f"arn:aws:s3:::{FOREIGN_BUCKET}"]},
                    ],
                }
            ]
        },
        {"TrailName": FOREIGN_TRAIL},
    )


def plain(value):
    """Saved evidence holds mapping proxies and tuples; compare as plain dicts and lists."""
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return value


def dicts(entry):
    return [plain(row) for row in entry.data]


def by(entries):
    return {entry.key: entry for entry in entries}


def test_trail_destinations_keep_own_names_and_class_foreign_ones():
    aws = clients()
    with Stubber(aws["cloudtrail"]) as ct, Stubber(aws["s3"]) as s3:
        trail_stubs(ct)
        s3.add_response("list_buckets", {"Buckets": [{"Name": OWN_BUCKET}]}, {})
        entries = by(tuple(CloudTrailCollector().collect(context(aws))))
    descriptions = entries["cloudtrail/trail_log_groups"]
    assert descriptions.status is CollectionStatus.collected
    assert dicts(descriptions) == [
        {
            "TrailARN": OWN_TRAIL,
            "CloudWatchLogsLogGroupArn": OWN_GROUP,
            "S3BucketName": OWN_BUCKET,
            "KmsKeyId": OWN_KEY,
        },
        {
            "TrailName": "example-org",
            "CloudWatchLogsLogGroupInAccount": False,
            "S3BucketClass": "outside_inventory",
            "KmsKeyInAccount": False,
        },
    ]


def test_selector_values_keep_own_resources_and_count_the_rest():
    aws = clients()
    with Stubber(aws["cloudtrail"]) as ct, Stubber(aws["s3"]) as s3:
        trail_stubs(ct)
        s3.add_response("list_buckets", {"Buckets": [{"Name": OWN_BUCKET}]}, {})
        coverage = by(tuple(CloudTrailCollector().collect(context(aws))))[
            "cloudtrail/management_event_coverage"
        ]
    own, foreign = dicts(coverage)
    (basic,) = own["EventSelectors"]
    assert basic["DataResources"] == [
        {
            "Type": "AWS::S3::Object",
            "Values": [OWN_SELECTOR],
            "ClassCounts": {"outside_inventory": 1},
        }
    ]
    (advanced,) = foreign["AdvancedEventSelectors"]
    assert advanced["FieldSelectors"] == [
        {
            "Field": "resources.ARN",
            "Equals": [],
            "ClassCounts": {"other_account": 1, "outside_inventory": 1},
        },
        {"Field": "eventSource", "Equals": [], "ClassCounts": {"not_kept": 1}},
    ]
    assert "audit" not in repr(advanced) and FOREIGN_BUCKET not in repr(advanced)
    assert foreign["CloudWatchLogsLogGroupInAccount"] is False
    assert "CloudWatchLogsLogGroupArn" not in foreign


def test_failed_bucket_listing_leaves_bucket_identity_unknown_and_never_names_it():
    aws = clients()
    with Stubber(aws["cloudtrail"]) as ct, Stubber(aws["s3"]) as s3:
        trail_stubs(ct)
        s3.add_client_error("list_buckets", service_error_code="AccessDenied")
        entries = by(tuple(CloudTrailCollector().collect(context(aws))))
    rows = dicts(entries["cloudtrail/trail_log_groups"])
    assert rows[0]["S3BucketClass"] == "unknown" and "S3BucketName" not in rows[0]
    assert OWN_BUCKET not in repr(rows) and FOREIGN_BUCKET not in repr(rows)
    assert rows[0]["BucketListingCode"] == "AccessDenied"
    (basic,) = dicts(entries["cloudtrail/management_event_coverage"])[0]["EventSelectors"]
    # Both selector values are unclassifiable without the listing: counted, never named.
    assert basic["DataResources"] == [
        {"Type": "AWS::S3::Object", "Values": [], "ClassCounts": {"unknown": 2}}
    ]
    assert OWN_SELECTOR not in repr(entries) and FOREIGN_SELECTOR not in repr(entries)


def test_organization_raw_projection_drops_management_email_and_arn():
    response = {
        "Organization": {
            "Id": "o-example",
            "Arn": f"arn:aws:organizations::{MANAGEMENT}:organization/o-example",
            "FeatureSet": "ALL",
            "MasterAccountArn": MANAGEMENT_ARN,
            "MasterAccountEmail": EMAIL,
            "MasterAccountId": MANAGEMENT,
            "AvailablePolicyTypes": [{"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"}],
        }
    }
    _, projected, _, status = Phase9Archive().project(
        "organizations",
        "organizations",
        "DescribeOrganization",
        params={},
        response=response,
        error=None,
        http_status=200,
        account_id=ACCOUNT,
    )
    assert status == "success"
    org = projected["Organization"]
    assert org["MasterAccountId"] == MANAGEMENT
    assert "MasterAccountEmail" not in org and "MasterAccountArn" not in org
    assert EMAIL not in repr(projected) and MANAGEMENT_ARN not in repr(projected)


def test_whole_snapshot_holds_no_foreign_identifier(tmp_path):
    aws = clients()
    organization = {
        "Organization": {
            "Id": "o-example",
            "Arn": f"arn:aws:organizations::{MANAGEMENT}:organization/o-example",
            "FeatureSet": "ALL",
            "MasterAccountArn": MANAGEMENT_ARN,
            "MasterAccountEmail": EMAIL,
            "MasterAccountId": MANAGEMENT,
            "AvailablePolicyTypes": [],
        }
    }
    with (
        Stubber(aws["cloudtrail"]) as ct,
        Stubber(aws["s3"]) as s3,
        Stubber(aws["organizations"]) as org,
    ):
        trail_stubs(ct)
        s3.add_response("list_buckets", {"Buckets": [{"Name": OWN_BUCKET}]}, {})
        for _ in range(2):  # both organization reads of the collector
            org.add_response("describe_organization", organization)
        result = take_snapshot(
            tmp_path, context(aws), collectors=[CloudTrailCollector(), OrganizationsCollector()]
        )
    output = tmp_path / "snapshots" / result.name
    texts = []
    for path in output.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            texts.append((path, gzip.decompress(data) if path.suffix == ".gz" else data))
    for path, text in texts:
        for word in FORBIDDEN:
            assert word.encode() not in text, (path, word)
    organization_saved = output / "evidence" / "organizations" / "organization" / "global.json"
    assert MANAGEMENT.encode() in organization_saved.read_bytes()
    assert MANAGEMENT.encode() in b"".join(text for _, text in texts)
    raw_org = [json.loads(text) for path, text in texts if "DescribeOrganization" in str(path)]
    assert raw_org and all(
        "MasterAccountEmail" not in row["response"]["Organization"] for row in raw_org
    )


def _source(region, status, rows):
    return RegionalCaptureEvidence(region, status, SimpleNamespace(data=rows))


@pytest.mark.parametrize(
    ("row", "destination"),
    [
        ({"S3BucketName": OWN_BUCKET}, "own"),
        ({"S3BucketName": FOREIGN_BUCKET}, "outside"),  # legacy snapshot: name kept, judged now
        ({"S3BucketClass": "outside_inventory"}, "outside"),
        ({"S3BucketClass": "unknown"}, "unknown"),
        ({}, "none"),
    ],
)
def test_trail_review_reads_saved_classes_and_legacy_names_the_same_way(row, destination):
    arn = OWN_TRAIL
    sources = {
        (COVERAGE, EAST): _source(
            EAST,
            "collected",
            [{"TrailARN": arn, "HomeRegion": EAST, "IsLogging": True, "EventSelectors": []}],
        ),
        (PROPERTIES, EAST): _source(
            EAST, "collected", [{"TrailARN": arn, "IsMultiRegionTrail": True}]
        ),
        (DESCRIPTIONS, EAST): _source(EAST, "collected", [{"TrailARN": arn, **row}]),
        ("inventory/s3_buckets", "global"): _source("global", "collected", [{"Name": OWN_BUCKET}]),
    }
    (trail,) = trail_review([EAST], sources).trails
    assert trail.destination == destination


def test_advanced_fields_outside_the_allowlist_are_counted_never_kept():
    from drystone.collect.aws.cloudtrail import _selectors_for_save

    coverage = {
        "AdvancedEventSelectors": [
            {
                "FieldSelectors": [
                    {"Field": "userIdentity.arn", "Equals": [FOREIGN_TRAIL, FOREIGN_FUNCTION]},
                    {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                ]
            }
        ]
    }
    _, advanced = _selectors_for_save(coverage, ACCOUNT, frozenset({OWN_BUCKET}))
    identity, resource_type = advanced[0]["FieldSelectors"]
    assert identity == {"Field": "userIdentity.arn", "ClassCounts": {"not_kept": 2}}
    assert resource_type == {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}
    assert FOREIGN_TRAIL not in repr(advanced) and FOREIGN_FUNCTION not in repr(advanced)


@pytest.mark.parametrize(
    ("value", "inventory", "expected"),
    [
        (OWN_SELECTOR, {OWN_BUCKET}, "own"),
        (FOREIGN_SELECTOR, {OWN_BUCKET}, "outside_inventory"),
        ("arn:aws:s3:::", {OWN_BUCKET}, "own"),
        ("arn:aws:s3:::/prefix", {OWN_BUCKET}, "unknown"),
        ("arn:aws:s3:111:bucket", {OWN_BUCKET}, "unknown"),
        (OWN_SELECTOR, None, "unknown"),
        (f"arn:aws:lambda:{EAST}:{ACCOUNT}:function:own-fn", {OWN_BUCKET}, "own"),
        (FOREIGN_FUNCTION, {OWN_BUCKET}, "other_account"),
        (f"arn:aws:lambda:{EAST}::function:no-account", {OWN_BUCKET}, "unknown"),
        ("not-an-arn", {OWN_BUCKET}, "unknown"),
        ("arn:aws:lambda", {OWN_BUCKET}, "unknown"),
    ],
)
def test_resource_classifier_fails_closed(value, inventory, expected):
    from drystone.collect.aws.cloudtrail import _resource_class

    assert _resource_class(value, ACCOUNT, inventory) == expected


def test_unparsable_resource_values_are_counted_not_kept():
    from drystone.collect.aws.cloudtrail import _classify_values

    kept, counts = _classify_values(
        [5, None, OWN_SELECTOR, "bare"], ACCOUNT, frozenset({OWN_BUCKET})
    )
    assert kept == [OWN_SELECTOR]
    assert counts == {"unknown": 3}


def test_selectors_are_rebuilt_from_closed_fields_only():
    """Unknown keys and free text on selectors and resources never reach the saved form."""
    from drystone.collect.aws.cloudtrail import _selectors_for_save

    leaking = {
        "EventSelectors": [
            {
                "ReadWriteType": "All",
                "IncludeManagementEvents": True,
                "ExcludeManagementEventSources": [
                    f"arn:aws:s3:::{FOREIGN_BUCKET}",
                    "kms.amazonaws.com",
                ],
                "Extra": FOREIGN_TRAIL,
                "DataResources": [
                    {"Type": "AWS::S3::Object", "Values": [], "Extra": FOREIGN_SELECTOR},
                    {"Type": f"arn:aws:s3:::{FOREIGN_BUCKET}", "Values": [OWN_SELECTOR]},
                ],
            }
        ],
        "AdvancedEventSelectors": [
            {
                "Name": f"audit {FOREIGN_BUCKET} {FOREIGN}",
                "FieldSelectors": [
                    {"Field": "eventSource", "Equals": [f"arn:aws:s3:::{FOREIGN_BUCKET}"]},
                    {"Field": "eventSource", "Equals": ["kms.amazonaws.com"]},
                    {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                ],
            }
        ],
    }
    basic, advanced = _selectors_for_save(leaking, ACCOUNT, frozenset({OWN_BUCKET}))
    saved = repr(basic) + repr(advanced)
    for word in (FOREIGN_BUCKET, FOREIGN, FOREIGN_TRAIL, FOREIGN_SELECTOR, "audit"):
        assert word not in saved, word
    assert set(basic[0]) == {
        "ReadWriteType",
        "IncludeManagementEvents",
        "ExcludeManagementEventSources",
        "DataResources",
        "ClassCounts",
    }
    assert set(advanced[0]) == {"FieldSelectors"}
    fields = advanced[0]["FieldSelectors"]
    assert fields[0] == {"Field": "eventSource", "Equals": [], "ClassCounts": {"not_kept": 1}}
    assert fields[1] == {"Field": "eventSource", "Equals": ["kms.amazonaws.com"]}
    assert fields[2] == {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}
