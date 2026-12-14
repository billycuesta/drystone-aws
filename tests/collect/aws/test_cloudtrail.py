"""CloudTrail description evidence remains available when detail APIs fail."""

from datetime import UTC, datetime

import pytest

from drystone.collect.aws.cloudtrail import CloudTrailCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

REGION = "us-east-1"
ACCOUNT = "123456789012"
ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/example"
GROUP = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:trail:*"
KEY = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/example"
NOW = datetime(2025, 1, 1, tzinfo=UTC)
ROOT_PATTERN = (
    '{ ($.userIdentity.type = "Root") && '
    "($.userIdentity.invokedBy NOT EXISTS) && "
    '($.eventType != "AwsServiceEvent") }'
)


class TrailClient:
    def list_buckets(self, **kwargs):
        # Only the audited account's buckets are listed; the other trail bucket is foreign.
        assert kwargs == {}
        return {"Buckets": [{"Name": "trail-archive"}]}

    def describe_trails(self, **kwargs):
        assert kwargs == {"includeShadowTrails": True}
        self.descriptions = getattr(self, "descriptions", 0) + 1
        return {
            "trailList": [
                {
                    "TrailARN": ARN,
                    "HomeRegion": REGION,
                    "IsMultiRegionTrail": True,
                    "CloudWatchLogsLogGroupArn": GROUP,
                    "S3BucketName": "trail-archive",
                    "KmsKeyId": KEY,
                },
                {"TrailARN": ARN + "-no-key", "S3BucketName": "other-archive"},
            ]
        }

    def get_trail_status(self, **kwargs):
        raise PermissionError("status denied")

    def get_event_selectors(self, **kwargs):
        raise PermissionError("selectors denied")


class Session:
    def __init__(self, client):
        self.trail_client = client

    def client(self, *args, **kwargs):
        return self.trail_client


@pytest.mark.parametrize("failed_call", ["get_trail_status", "get_event_selectors"])
def test_description_survives_detail_failure_for_both_consumers(failed_call):
    class FailingClient(TrailClient):
        def get_trail_status(self, **kwargs):
            if failed_call == "get_trail_status":
                raise PermissionError("status denied")
            return {"IsLogging": True}

        def get_event_selectors(self, **kwargs):
            if failed_call == "get_event_selectors":
                raise PermissionError("selectors denied")
            return {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]}

    client = FailingClient()
    ctx = CollectionContext(
        session=Session(client), account_id=ACCOUNT, regions=(REGION,), clock=lambda: NOW
    )
    entries = tuple(CloudTrailCollector().collect(ctx))
    by_key = {entry.key: entry for entry in entries}
    assert by_key["cloudtrail/trail_log_groups"].status is CollectionStatus.collected
    assert list(by_key["cloudtrail/trail_log_groups"].data) == [
        {
            "TrailARN": ARN,
            "CloudWatchLogsLogGroupArn": GROUP,
            "S3BucketName": "trail-archive",
            "KmsKeyId": KEY,
        },
        {
            "TrailARN": ARN + "-no-key",
            "CloudWatchLogsLogGroupArn": None,
            "S3BucketClass": "outside_inventory",
            "KmsKeyId": None,
        },
    ]
    assert client.descriptions == 1
    assert by_key["cloudtrail/management_event_coverage"].status is not CollectionStatus.collected
    assert by_key["cloudtrail/management_event_coverage"].data is None
