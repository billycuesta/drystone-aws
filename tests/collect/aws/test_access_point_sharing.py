"""An access point policy is projected before either evidence or raw persistence."""

import gzip
import json
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

import boto3
import pytest
from botocore.config import Config

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_public_storage import response
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, FixedSession

KEY = "s3/access_point_sharing"
REMOTE = "111111111111"
MARKER = "do-not-save-opaque-access-point-text"


def capture(tmp_path, mode):
    seen = []

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        query = parse_qs(urlsplit(request.url).query)
        seen.append((operation, query))
        assert request.headers["x-amz-account-id"] == ACCOUNT.encode()
        if operation == "ListAccessPoints":
            if query:
                assert query == {"nextToken": [MARKER]}
                if mode == "invalid":
                    return response(request, "<ListAccessPointsResult/>")
                return response(
                    request, "<ListAccessPointsResult><AccessPointList/></ListAccessPointsResult>"
                )
            return response(
                request,
                (
                    f"<ListAccessPointsResult><NextToken>{MARKER}</NextToken><AccessPointList>"
                    "<AccessPoint><Name>example-point</Name><NetworkOrigin>VPC</NetworkOrigin>"
                    f"<Bucket>example-bucket</Bucket><BucketAccountId>{ACCOUNT}</BucketAccountId>"
                    f"<Alias>{MARKER}</Alias></AccessPoint></AccessPointList></ListAccessPointsResult>"
                ),
            )
        assert urlsplit(request.url).path.endswith("/example-point/policy")
        if mode == "denied":
            return response(
                request, f"<Error><Code>AccessDenied</Code><Message>{MARKER}</Message></Error>", 403
            )
        document = {
            "Statement": [
                {
                    "Sid": MARKER,
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Principal": {"AWS": [REMOTE, "*"]},
                    "Resource": f"arn:aws:s3:{EAST}:{ACCOUNT}:accesspoint/example-point/object/*",
                    "Condition": {"StringEquals": {"aws:PrincipalTag/whatever": MARKER}},
                },
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Principal": {"AWS": "222222222222"},
                    "Resource": f"arn:aws:s3:{EAST}:{ACCOUNT}:accesspoint/unrelated-point/object/*",
                },
            ]
        }
        return response(
            request,
            f"<GetAccessPointPolicyResult><Policy>{escape(json.dumps(document))}</Policy></GetAccessPointPolicyResult>",
        )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client(
        "s3control", region_name=EAST, config=Config(retries={"max_attempts": 0})
    )
    client.meta.events.register("before-send", reply)
    ctx = CollectionContext(FixedSession({("s3control", EAST): client}), ACCOUNT, regions=(EAST,))
    owners = [collector for collector in default_collectors() if KEY in collector.produces]
    assert len(owners) == 1, "missing access point policy collector"
    snapshot = take_snapshot(tmp_path, ctx, collectors=owners)
    assert seen == [("ListAccessPoints", {}), ("ListAccessPoints", {"nextToken": [MARKER]})] + (
        [] if mode == "invalid" else [("GetAccessPointPolicy", {})]
    )
    root = tmp_path / "snapshots" / snapshot.name
    for path in root.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            assert MARKER.encode() not in (gzip.decompress(raw) if path.suffix == ".gz" else raw)
    return root, _saved(root, KEY)


@pytest.mark.parametrize("mode", ["ok", "denied", "invalid"])
def test_access_point_policy_read_is_closed_and_discards_failed_region(tmp_path, mode):
    _, saved = capture(tmp_path, mode)
    if mode == "ok":
        assert saved["status"] == "collected"
        assert saved["data"] == [
            {
                "Name": "example-point",
                "Bucket": "example-bucket",
                "BucketAccountId": ACCOUNT,
                "Principals": [REMOTE],
                "PolicyLimited": True,
            }
        ]
    else:
        assert saved["status"] == ("access_denied" if mode == "denied" else "error")
        assert saved["data"] is None
