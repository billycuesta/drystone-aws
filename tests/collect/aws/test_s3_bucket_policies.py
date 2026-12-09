"""Exercise the full-snapshot bucket-policy collector through botocore's HTTP parser."""

import gzip
import json
from functools import partial
from urllib.parse import parse_qs, urlsplit

from botocore.awsrequest import AWSResponse

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext, run_collectors
from drystone.core.evidence import CollectionStatus
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession, clients

KEY = "s3/bucket_policies"
MARKER = "UNRELATED_BUCKET_POLICY_SENTINEL"
DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Principal": "*", "Resource": "*"}],
}
OUTSIDE = "ap-south-1"
NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'


def _collectors():
    return [collector for collector in default_collectors() if KEY in collector.produces]


def _error(code):
    return f"<Error><Code>{code}</Code><Message>{MARKER}</Message></Error>"


def _bucket_list(names, *, token=None):
    buckets = "".join(
        f"<Bucket><Name>{name}</Name><CreationDate>2026-01-01T00:00:00Z</CreationDate>"
        f"<BucketArn>{MARKER}</BucketArn></Bucket>"
        for name in names
    )
    continuation = f"<ContinuationToken>{token}</ContinuationToken>" if token else ""
    return (
        f"<ListAllMyBucketsResult {NS}><Owner><ID>{MARKER}</ID></Owner>"
        f"<Buckets>{buckets}</Buckets>{continuation}</ListAllMyBucketsResult>"
    )


def _scenario(*, list_failure=False, empty=False):
    aws = clients()
    expected = [
        ("ListBuckets", EAST, None, 200, _bucket_list(["allowed", "outside"], token=MARKER)),
        ("ListBuckets", EAST, None, 403, _error("AccessDenied"))
        if list_failure
        else ("ListBuckets", EAST, None, 200, _bucket_list(["denied", "absent"])),
    ]
    if empty:
        expected = [("ListBuckets", EAST, None, 200, _bucket_list([]))]
    elif not list_failure:
        for name, location, region, status, body in (
            ("absent", "", EAST, 404, _error("NoSuchBucketPolicy")),
            ("allowed", "EU", WEST, 200, json.dumps(DOCUMENT)),
            ("denied", EAST, EAST, 403, _error("AccessDenied")),
            ("outside", OUTSIDE, OUTSIDE, None, None),
        ):
            expected.append(
                (
                    "GetBucketLocation",
                    EAST,
                    name,
                    200,
                    f"<LocationConstraint {NS}>{location}</LocationConstraint><!--{MARKER}-->",
                ),
            )
            if status is not None:
                expected.append(("GetBucketPolicy", region, name, status, body))
    reads = []

    def respond(region, request, event_name, **kwargs):
        operation = event_name.rsplit(".", 1)[-1]
        url = urlsplit(request.url)
        bucket = None
        if operation != "ListBuckets":
            host = url.hostname.split(".", 1)[0]
            bucket = url.path.strip("/") if host == "s3" else host
        owner = request.headers.get("x-amz-expected-bucket-owner")
        reads.append((operation, region, bucket, owner, parse_qs(url.query)))
        _, _, _, status, body = expected[len(reads) - 1]
        return AWSResponse(request.url, status, {"x-unrelated": MARKER}, Body(body.encode()))

    def inject_unrelated(parsed, **kwargs):
        parsed["Unrelated"] = MARKER

    for region in (EAST, WEST):
        s3 = aws["s3", region]
        s3.meta.events.register("before-send.s3", partial(respond, region))
        s3.meta.events.register_first("after-call.s3.GetBucketPolicy", inject_unrelated)
    return CollectionContext(FixedSession(aws), ACCOUNT, regions=(EAST, WEST)), expected, reads


def _assert_calls(expected, reads):
    assert [r[:4] for r in reads] == [
        (operation, region, bucket, ACCOUNT.encode() if bucket else None)
        for operation, region, bucket, _, _ in expected
    ]
    assert reads[0][4] == {"max-buckets": ["1000"]}
    if len(reads) > 1:
        assert reads[1][4]["continuation-token"] == [MARKER]


def test_full_bucket_policies_match_allowlisted_raw_archives(tmp_path):
    ctx, expected, reads = _scenario()
    result = take_snapshot(tmp_path, ctx, collectors=_collectors())
    root = tmp_path / "snapshots" / result.name
    saved = json.loads((root / "evidence" / KEY / "global.json").read_text())
    _assert_calls(expected, reads)
    assert saved["status"] == "collected"
    rows = {row["bucket"]: row for row in saved["data"]}
    assert set(rows) == {"allowed", "absent", "denied", "outside"}
    assert rows["outside"] == {
        "bucket": "outside",
        "region": OUTSIDE,
        "status": "outside confirmed regions",
        "location": {"status": "readable"},
    }
    assert {name: row["policy"] for name, row in rows.items() if name != "outside"} == {
        "allowed": {"status": "readable", "Policy": DOCUMENT},
        "absent": {"status": "verified absence"},
        "denied": {"status": "denied"},
    }
    listings = []
    seen = []
    for path in sorted((root / "raw/s3").rglob("*.json.gz")):
        record = json.loads(gzip.decompress(path.read_bytes()))
        assert record["response_metadata"] == {}
        operation = record["operation"]
        bucket = record["params"].get("Bucket")
        seen.append((operation, record["client_region"], bucket, record["http_status"]))
        if operation == "ListBuckets":
            assert record["params"] == {} and record["error"] is None
            assert record["coverage"] == "readable"
            listings.append(record["response"])
            continue
        assert record["params"] == {"Bucket": bucket, "ExpectedBucketOwner": ACCOUNT}
        row = rows[bucket]
        if operation == "GetBucketLocation":
            assert record["response"] == {"LocationConstraint": row["region"]}
            assert record["coverage"] == row["location"]["status"]
            assert record["error"] is None
        else:
            assert record["client_region"] == row["region"]
            assert record["coverage"] == row["policy"]["status"]
            assert record["response"] == ({"Policy": DOCUMENT} if bucket == "allowed" else None)
            code = {"absent": "NoSuchBucketPolicy", "denied": "AccessDenied"}.get(bucket)
            assert record["error"] == ({"code": code} if code else None)
    assert listings == [
        {"Buckets": [{"Name": "allowed"}, {"Name": "outside"}]},
        {"Buckets": [{"Name": "denied"}, {"Name": "absent"}]},
    ]
    assert sorted(seen) == sorted(read[:4] for read in expected)
    for path in root.rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            if path.suffix == ".gz":
                content = gzip.decompress(content)
            assert MARKER.encode() not in content, path
    assert verify_snapshot(root).ok


def test_an_empty_account_bucket_listing_is_collected():
    ctx, expected, reads = _scenario(empty=True)
    entry = run_collectors(ctx, _collectors()).get(KEY)
    _assert_calls(expected, reads)
    assert entry.status is CollectionStatus.collected
    assert entry.data == ()
    assert entry.api_calls == ("s3:ListAllMyBuckets",)


def test_a_failed_listing_page_is_not_verified_empty_or_used_for_policy_reads():
    ctx, expected, reads = _scenario(list_failure=True)
    entry = run_collectors(ctx, _collectors()).get(KEY)
    _assert_calls(expected, reads)
    assert entry.status is CollectionStatus.access_denied
    assert entry.data is None
    assert entry.error_code == "AccessDenied"
    # The evidence schema requires an error_message; it contains the code only.
    assert entry.error_message == "AccessDenied"
