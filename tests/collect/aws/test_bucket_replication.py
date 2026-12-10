"""Capture S3 replication via real botocore with stubbed HTTP."""

import gzip

import pytest

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_store_settings import (
    ACCOUNT,
    MARKER,
    WEST,
    _scenario,
    bucket_listing,
    step,
)

KEY = "s3/bucket_replication"
REMOTE = "111111111111"


def capture(tmp_path, mode):
    owner = {"ExpectedBucketOwner": ACCOUNT}
    rules = (
        f"<ReplicationConfiguration><Role>{MARKER}</Role>"
        f"<Rule><ID>{MARKER}</ID><Filter><Prefix>{MARKER}</Prefix></Filter><Status>Enabled</Status>"
        f"<Destination><Bucket>arn:aws:s3:::example-target</Bucket><Account>{REMOTE}</Account>"
        f"<StorageClass>{MARKER}</StorageClass></Destination></Rule>"
        f"<Rule><Status>Disabled</Status><Destination><Bucket>arn:aws:s3:::example-other</Bucket>"
        f"<Account>{MARKER}</Account></Destination></Rule></ReplicationConfiguration>"
    )
    status = 200
    if mode == "invalid":
        rules = (
            "<ReplicationConfiguration><Rule><Status>Enabled</Status></Rule>"
            "</ReplicationConfiguration>"
        )
    if mode == "denied":
        status, rules = 403, f"<Error><Code>AccessDenied</Code><Message>{MARKER}</Message></Error>"
    steps = [
        step("ListBuckets", bucket_listing("example-one", token=MARKER), **{"max-buckets": "1000"}),
        step(
            "ListBuckets",
            bucket_listing("example-two"),
            **{"max-buckets": "1000", "continuation-token": MARKER},
        ),
    ]
    if mode == "bad_page":
        steps[1] = step(
            "ListBuckets",
            f"<wrong>{MARKER}</wrong>",
            **{"max-buckets": "1000", "continuation-token": MARKER},
        )
    else:
        steps += [
            step(
                "GetBucketLocation",
                "<LocationConstraint>EU</LocationConstraint>",
                Bucket="example-one",
                **owner,
            ),
            step(
                "GetBucketReplication",
                "<Error><Code>ReplicationConfigurationNotFoundError</Code></Error>",
                status=404,
                region=WEST,
                Bucket="example-one",
                **owner,
            ),
            step(
                "GetBucketLocation",
                "<LocationConstraint>EU</LocationConstraint>",
                Bucket="example-two",
                **owner,
            ),
            step(
                "GetBucketReplication",
                rules,
                status=status,
                region=WEST,
                Bucket="example-two",
                **owner,
            ),
        ]
    ctx, calls = _scenario("s3", steps, regions=(steps[0][0][0], WEST))
    owners = [c for c in default_collectors() if KEY in c.produces]
    assert len(owners) == 1, "missing bucket replication collector"
    snapshot = take_snapshot(tmp_path, ctx, collectors=owners)
    assert calls == [expected for expected, _, _ in steps]
    root = tmp_path / "snapshots" / snapshot.name
    assert verify_snapshot(root).ok
    for path in tmp_path.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert MARKER.encode() not in (
                gzip.decompress(contents) if path.suffix == ".gz" else contents
            ), path
    return root, _saved(root, KEY, "global")


@pytest.mark.parametrize("mode", ["ok", "denied", "invalid", "bad_page"])
def test_replication_pagination_projection_and_failures(tmp_path, mode):
    _, saved = capture(tmp_path, mode)
    if mode == "ok":
        assert saved["status"] == "collected"
        assert saved["data"] == [
            {"Bucket": "example-one", "Region": WEST, "Rules": []},
            {
                "Bucket": "example-two",
                "Region": WEST,
                "Rules": [
                    {
                        "Status": "Enabled",
                        "Bucket": "arn:aws:s3:::example-target",
                        "Account": REMOTE,
                    },
                    {"Status": "Disabled", "Bucket": "arn:aws:s3:::example-other"},
                ],
            },
        ]
    else:
        assert saved["status"] == ("access_denied" if mode == "denied" else "error")
        assert saved["data"] is None
