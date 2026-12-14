"""Collect only observed CloudTrail destinations, without crossing account or region scope."""

from contextlib import ExitStack, contextmanager
from functools import partial
from io import BytesIO

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.stub import Stubber

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext, run_collectors
from drystone.core.evidence import CollectionStatus

ACCOUNT = "123456789012"
EAST = "us-east-1"
WEST = "eu-west-1"
KEY = "s3/trail_destinations"


def params(bucket):
    return {"Bucket": bucket, "ExpectedBucketOwner": ACCOUNT}


def clients(regions=(EAST, WEST)):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    return {
        (service, r): session.client(service, region_name=r)
        for service in ("s3", "cloudtrail")
        for r in regions
    }


def collectors():
    return [c for c in default_collectors() if c.service in ("cloudtrail", "s3")]


class FixedSession:
    def __init__(self, by_region):
        self.by_region = by_region

    def client(self, *, service_name, region_name, **kwargs):
        return self.by_region[service_name, region_name]


def trail(archive):
    return {
        "TrailARN": f"arn:aws:cloudtrail:{EAST}:{ACCOUNT}:trail/{archive}",
        "HomeRegion": EAST,
        "S3BucketName": archive,
    }


def describe(stub, buckets):
    stub.add_response(
        "describe_trails", {"trailList": [trail(b) for b in buckets]}, {"includeShadowTrails": True}
    )
    if buckets:
        stub.add_client_error(
            "get_trail_status",
            service_error_code="AccessDenied",
            expected_params={"Name": trail(buckets[0])["TrailARN"]},
        )


def test_scope_deduplication_and_independent_coverage():
    aws = clients()
    with (
        Stubber(aws["cloudtrail", EAST]) as trail_east,
        Stubber(aws["cloudtrail", WEST]) as trail_west,
        Stubber(aws["s3", EAST]) as east,
        Stubber(aws["s3", WEST]) as west,
    ):
        east.add_response(
            "list_buckets",
            {
                "Buckets": [
                    {"Name": n}
                    for n in (
                        "local-archive",
                        "outside-archive",
                        "unknown-archive",
                        "partial-archive",
                        "no-location",
                    )
                ]
            },
            {},
        )
        describe(
            trail_east,
            [
                "local-archive",
                "outside-archive",
                "unknown-archive",
                "partial-archive",
                "no-location",
            ],
        )
        trail_west.add_response(
            "describe_trails",
            {"trailList": [trail("local-archive")]},
            {"includeShadowTrails": True},
        )
        trail_east.add_client_error(
            "get_trail_status",
            service_error_code="AccessDenied",
            expected_params={"Name": trail("local-archive")["TrailARN"]},
        )
        east.add_response(
            "get_bucket_location", {"LocationConstraint": "EU"}, params("local-archive")
        )
        west.add_client_error(
            "get_bucket_policy",
            service_error_code="NoSuchBucketPolicy",
            http_status_code=404,
            expected_params=params("local-archive"),
        )
        west.add_response(
            "get_bucket_versioning",
            {"Status": "Enabled", "MFADelete": "Enabled"},
            params("local-archive"),
        )
        west.add_client_error(
            "get_object_lock_configuration",
            service_error_code="ObjectLockConfigurationNotFoundError",
            http_status_code=404,
            expected_params=params("local-archive"),
        )
        east.add_response("get_bucket_location", {}, params("no-location"))
        east.add_response(
            "get_bucket_location", {"LocationConstraint": "ap-south-1"}, params("outside-archive")
        )
        east.add_response(
            "get_bucket_location", {"LocationConstraint": ""}, params("partial-archive")
        )
        east.add_client_error(
            "get_bucket_policy",
            service_error_code="AccessDenied",
            http_status_code=403,
            expected_params=params("partial-archive"),
        )
        east.add_response("get_bucket_versioning", {}, params("partial-archive"))
        east.add_response("get_object_lock_configuration", {}, params("partial-archive"))
        east.add_client_error(
            "get_bucket_location",
            service_error_code="AccessDenied",
            http_status_code=403,
            expected_params=params("unknown-archive"),
        )
        ctx = CollectionContext(FixedSession(aws), ACCOUNT, regions=(EAST, WEST))
        selected = collectors()
        snapshot = run_collectors(ctx, selected)
        for stub in (east, west, trail_east, trail_west):
            stub.assert_no_pending_responses()
        data = {row["bucket"]: row for row in snapshot.get(KEY).data}
        assert set(data) == {
            "local-archive",
            "no-location",
            "outside-archive",
            "unknown-archive",
            "partial-archive",
        }
        local = data["local-archive"]
        assert (local["region"], local["status"]) == (WEST, "readable")
        assert local["policy"] == local["object_lock"] == {"status": "verified absence"}
        assert local["versioning"] == {
            "status": "readable",
            "Status": "Enabled",
            "MFADelete": "Enabled",
        }
        assert data["outside-archive"] == {
            "bucket": "outside-archive",
            "region": "ap-south-1",
            "status": "outside confirmed regions",
            "location": {"status": "readable"},
        }
        assert data["unknown-archive"] == {
            "bucket": "unknown-archive",
            "status": "not readable from the audited account",
            "location": {"status": "not readable from the audited account"},
        }
        assert data["no-location"] == {
            "bucket": "no-location",
            "status": "missing",
            "location": {"status": "missing"},
        }
        partial = data["partial-archive"]
        assert partial["policy"] == {"status": "denied"}
        assert partial["versioning"] == {"status": "readable"}
        assert partial["object_lock"] == {"status": "missing"}
        assert partial["region"] == EAST
        # An S3-only invocation has no trail inventory. It is not a verified empty inventory.
        missing = run_collectors(ctx, selected[1:]).get(KEY)
        assert missing.status is CollectionStatus.error
        assert missing.data is None

        describe(trail_east, [])
        describe(trail_west, [])
        empty = run_collectors(ctx, selected).get(KEY)
        assert empty.status is CollectionStatus.collected
        assert empty.data == ()


class Body(BytesIO):
    def stream(self, **kwargs):
        yield self.read()


LOCATION_CASES = [("eu-central-1", "eu-central-1"), ("", EAST), ("EU", WEST)]
LOCATION_SENTINEL = "UNRELATED_LOCATION_SENTINEL"


@contextmanager
def xml_destination(location, region):
    """Use S3's real HTTP parser, not Stubber's already-parsed dictionaries."""
    regions = (EAST,) if region == EAST else (EAST, region)
    aws = clients(regions)
    xml_ns = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
    bodies = {
        "ListBuckets": (
            f"<ListAllMyBucketsResult {xml_ns}><Buckets><Bucket><Name>archive</Name>"
            "</Bucket></Buckets></ListAllMyBucketsResult>"
        ),
        "GetBucketLocation": (
            f"<LocationConstraint {xml_ns}>{location}</LocationConstraint>"
            f"<!--{LOCATION_SENTINEL}-->"
        ),
        "GetBucketPolicy": '{"Statement":[]}',
        "GetBucketVersioning": (
            f"<VersioningConfiguration {xml_ns}><Status>Enabled</Status></VersioningConfiguration>"
        ),
        "GetObjectLockConfiguration": (
            f"<ObjectLockConfiguration {xml_ns}>"
            "<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
        ),
    }
    reads = []

    def respond(client_region, request, event_name, **kwargs):
        operation = event_name.rsplit(".", 1)[-1]
        reads.append((operation, client_region, request.headers.get("x-amz-expected-bucket-owner")))
        return AWSResponse(
            request.url,
            200,
            {"x-unrelated": LOCATION_SENTINEL},
            Body(bodies[operation].encode()),
        )

    with ExitStack() as stack:
        for client_region in regions:
            aws["s3", client_region].meta.events.register(
                "before-send.s3", partial(respond, client_region)
            )
            trail_stub = stack.enter_context(Stubber(aws["cloudtrail", client_region]))
            describe(trail_stub, ["archive"] if client_region == EAST else [])
            stack.callback(trail_stub.assert_no_pending_responses)
        yield CollectionContext(FixedSession(aws), ACCOUNT, regions=regions), reads


@pytest.mark.parametrize(("location", "region"), LOCATION_CASES)
def test_collector_reads_destination_in_region_from_location_xml(location, region):
    with xml_destination(location, region) as (ctx, reads):
        entry = run_collectors(ctx, collectors()).get(KEY)

    assert entry.status is CollectionStatus.collected
    (bucket,) = entry.data
    assert bucket["region"] == region
    assert bucket["location"] == {"status": "readable"}
    assert bucket["policy"] == {"status": "readable", "Policy": {"Statement": ()}}
    assert bucket["versioning"] == {"status": "readable", "Status": "Enabled"}
    assert bucket["object_lock"] == {
        "status": "readable",
        "ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"},
    }
    assert reads == [
        ("ListBuckets", EAST, None),
        ("GetBucketLocation", EAST, ACCOUNT.encode()),
        ("GetBucketPolicy", region, ACCOUNT.encode()),
        ("GetBucketVersioning", region, ACCOUNT.encode()),
        ("GetObjectLockConfiguration", region, ACCOUNT.encode()),
    ]


def test_s3_redirect_does_not_probe_ownership_or_retry_an_unconfirmed_endpoint():
    aws = clients()
    calls = []

    def respond(request, event_name, **kwargs):
        calls.append((event_name, request.headers.get("x-amz-expected-bucket-owner")))
        if event_name.endswith(".ListBuckets"):
            listing = (
                b"<ListAllMyBucketsResult><Buckets><Bucket><Name>unknown-archive</Name>"
                b"</Bucket></Buckets></ListAllMyBucketsResult>"
            )
            return AWSResponse(request.url, 200, {}, Body(listing))
        # No region hint: the SDK would ordinarily try HeadBucket without ExpectedBucketOwner.
        body = Body(
            b"<Error><Code>PermanentRedirect</Code><Message>Wrong endpoint</Message></Error>"
        )
        return AWSResponse(request.url, 301, {}, body)

    aws["s3", EAST].meta.events.register("before-send.s3", respond)
    with Stubber(aws["cloudtrail", EAST]) as trail_east:
        describe(trail_east, ["unknown-archive"])
        snapshot = run_collectors(
            CollectionContext(FixedSession(aws), ACCOUNT, regions=(EAST,)), collectors()
        )
    # The account listing is one read; the destination is probed once, with the owner check.
    assert [c for c in calls if c[0].endswith(".GetBucketLocation")] == [
        ("before-send.s3.GetBucketLocation", ACCOUNT.encode())
    ]
    assert snapshot.get(KEY).data[0]["status"] == "not readable from the audited account"
