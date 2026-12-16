"""Inspector coverage archives counts only; per-resource coverage never reaches raw."""

import gzip
import json

import boto3
from botocore.awsrequest import AWSResponse

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, Body, FixedSession

KEY = "inspector2/coverage"
MARKER = "inspector-coverage-payload-must-not-be-archived"


def test_inspector_coverage_raw_archive_keeps_only_counts(tmp_path):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client("inspector2", region_name=EAST)
    operations = []
    replies = {
        "BatchGetAccountStatus": {
            "accounts": [{"accountId": ACCOUNT, "state": {"status": "ENABLED"}}]
        },
        "ListCoverage": {
            "coveredResources": [
                {
                    "accountId": ACCOUNT,
                    "resourceId": MARKER,
                    "resourceType": "AWS_EC2_INSTANCE",
                    "scanType": "PACKAGE",
                    "scanStatus": {"statusCode": "ACTIVE", "reason": "SUCCESSFUL"},
                    "resourceMetadata": {"tags": {MARKER: MARKER}},
                }
            ]
        },
        "ListFindings": {"findings": []},
    }

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        operations.append(operation)
        return AWSResponse(request.url, 200, {}, Body(json.dumps(replies[operation]).encode()))

    client.meta.events.register("before-send", reply)
    owners = [collector for collector in default_collectors() if KEY in collector.produces]
    assert len(owners) == 1
    context = CollectionContext(
        FixedSession({("inspector2", EAST): client}), ACCOUNT, regions=(EAST,)
    )
    result = take_snapshot(tmp_path, context, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    saved = json.loads((root / "evidence" / KEY / f"{EAST}.json").read_text())
    assert "ListCoverage" in operations
    assert saved["status"] == "collected"
    assert MARKER not in json.dumps(saved)
    records = [
        json.loads(gzip.decompress(path.read_bytes()))
        for path in (root / "raw" / "inspector2" / "ListCoverage").rglob("*.json.gz")
    ]
    assert len(records) == 1
    assert set(records[0]["response"]) == {"rows"}
    assert records[0]["params"] == {}
    for path in tmp_path.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            if path.suffix == ".gz":
                contents = gzip.decompress(contents)
            assert MARKER.encode() not in contents, path
    assert verify_snapshot(root).ok
