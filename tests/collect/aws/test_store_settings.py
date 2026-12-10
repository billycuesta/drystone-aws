"""Exercise store settings through real botocore HTTP parsers and saved snapshots."""

import gzip
import json
from functools import partial
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.config import Config

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import (
    current_full_regional_sources,
    current_snapshot,
    take_snapshot,
)
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession

KEYS = {
    "s3": "s3/bucket_settings",
    "dynamodb": "dynamodb/table_settings",
    "sqs": "sqs/queue_settings",
    "sns": "sns/topic_settings",
}
MARKER = "do-not-save-store-settings-sentinel"
KMS = f"arn:aws:kms:{EAST}:{ACCOUNT}:key/12345678-0000-4000-8000-123456789012"
TABLE = f"arn:aws:dynamodb:{EAST}:{ACCOUNT}:table/one"
TOPIC = f"arn:aws:sns:{EAST}:{ACCOUNT}:one.fifo"
QUEUE = f"https://sqs.{EAST}.amazonaws.com/{ACCOUNT}/one"
TAGS = [
    {"Key": "Sensitivity", "Value": "CONFIDENTIAL"},
    {"Key": "PCI", "Value": MARKER},
    {"Key": MARKER, "Value": "Public"},
]
SAVED_TAGS = [{"Key": "sensitivity", "Value": "confidential"}]


def _scenario(service, steps, regions=(EAST,)):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    calls = []

    def reply(region, request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        if service == "s3":
            url = urlsplit(request.url)
            query = {key: values[0] for key, values in parse_qs(url.query).items()}
            if operation == "ListBuckets":
                assert request.headers.get("x-amz-expected-bucket-owner") is None
                params = query
            else:
                host = url.hostname.split(".", 1)[0]
                bucket = url.path.strip("/") if host == "s3" else host
                params = {"Bucket": bucket, "ExpectedBucketOwner": ACCOUNT}
                assert request.headers["x-amz-expected-bucket-owner"] == ACCOUNT.encode()
        elif service == "sns":
            params = {key: values[0] for key, values in parse_qs(request.body).items()}
            assert params.pop("Action") == operation
            del params["Version"]
        else:
            params = json.loads(request.body)
        calls.append((region, operation, params))
        expected, status, body = steps[len(calls) - 1]
        assert calls[-1] == expected
        encoded = body if isinstance(body, str) else json.dumps(body)
        return AWSResponse(
            request.url, status, {"x-amzn-requestid": MARKER}, Body(encoded.encode())
        )

    clients = {}
    for region in regions:
        client = clients[service, region] = session.client(
            service, region_name=region, config=Config(retries={"max_attempts": 0})
        )
        client.meta.events.register("before-send", partial(reply, region))
    return CollectionContext(FixedSession(clients), ACCOUNT, regions=regions), calls


def step(operation, body, *, region=EAST, status=200, **params):
    return (region, operation, params), status, body


def capture(tmp_path, service, steps, regions=(EAST,)):
    ctx, calls = _scenario(service, steps, regions)
    owners = [
        collector for collector in default_collectors() if KEYS[service] in collector.produces
    ]
    assert len(owners) == 1, f"missing owner of {KEYS[service]}"
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    assert calls == [expected for expected, _, _ in steps]
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    for path in tmp_path.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert MARKER.encode() not in (
                gzip.decompress(contents) if path.suffix == ".gz" else contents
            ), path
    index = json.loads((root / "raw/index.json").read_text())
    raw = [json.loads(gzip.decompress((root / item["path"]).read_bytes())) for item in index]
    assert [(r["region"], r["operation"]) for r in raw] == [call[:2] for call in calls]
    assert all(r["response_metadata"] == {} for r in raw)
    return root, raw


def bucket_listing(*names, token=""):
    buckets = "".join(f"<Bucket><Name>{name}</Name></Bucket>" for name in names)
    continuation = f"<ContinuationToken>{token}</ContinuationToken>" if token else ""
    return (
        f"<ListAllMyBucketsResult><Buckets>{buckets}</Buckets>"
        f"{continuation}</ListAllMyBucketsResult>"
    )


def sns(operation, inner):
    return (
        f"<{operation}Response><{operation}Result>{inner}</{operation}Result></{operation}Response>"
    )


def test_bucket_settings_are_global_and_closed(tmp_path):
    bucket = {"Bucket": "one", "ExpectedBucketOwner": ACCOUNT}
    outside = {**bucket, "Bucket": "two"}
    steps = [
        step("ListBuckets", bucket_listing("one", token=MARKER), **{"max-buckets": "1000"}),
        step(
            "ListBuckets",
            bucket_listing("two"),
            **{"max-buckets": "1000", "continuation-token": MARKER},
        ),
        step("GetBucketLocation", "<LocationConstraint>EU</LocationConstraint>", **bucket),
        step(
            "GetBucketEncryption",
            f"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>{KMS}</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>",
            region=WEST,
            **bucket,
        ),
        step(
            "GetBucketVersioning",
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            region=WEST,
            **bucket,
        ),
        step(
            "GetObjectLockConfiguration",
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
            region=WEST,
            **bucket,
        ),
        step(
            "GetBucketLifecycleConfiguration",
            f"<LifecycleConfiguration><Rule><ID>{MARKER}</ID><Filter><Prefix>{MARKER}</Prefix></Filter><Status>Enabled</Status><Expiration><Days>90</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration></Rule><Rule><Filter/><Status>Disabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>",
            region=WEST,
            **bucket,
        ),
        step(
            "GetBucketTagging",
            "<Tagging><TagSet>"
            + "".join(f"<Tag><Key>{t['Key']}</Key><Value>{t['Value']}</Value></Tag>" for t in TAGS)
            + "</TagSet></Tagging>",
            region=WEST,
            **bucket,
        ),
        step("GetBucketLocation", "<LocationConstraint>ap-south-1</LocationConstraint>", **outside),
    ]
    root, raw = capture(tmp_path, "s3", steps, (EAST, WEST))
    saved = _saved(root, KEYS["s3"], "global")
    expected = {
        "Bucket": "one",
        "Region": WEST,
        "Encryption": [{"Algorithm": "aws:kms", "KmsKey": KMS, "BucketKeyEnabled": True}],
        "Versioning": {"Status": "Enabled"},
        "ObjectLock": {"Enabled": True, "Mode": "GOVERNANCE", "Days": 7},
        "Lifecycle": [
            {"Status": "Enabled", "Scope": "filtered", "ExpiryDays": 90, "NoncurrentDays": 30},
            {"Status": "Disabled", "Scope": "whole_bucket", "ExpiredObjectDeleteMarker": True},
        ],
        "Tags": SAVED_TAGS,
    }
    assert saved["status"] == "collected"
    assert saved["data"] == [
        expected,
        {"Bucket": "two", "Region": "ap-south-1", "Coverage": "outside_confirmed_regions"},
    ]
    assert [r["params"] for r in raw] == [{}, {}, *[bucket] * 6, outside]
    assert [r["response"] for r in raw] == [
        {"Buckets": [{"Name": "one"}]},
        {"Buckets": [{"Name": "two"}]},
        {"LocationConstraint": WEST},
        *[
            {field: expected[field]}
            for field in ("Encryption", "Versioning", "ObjectLock", "Lifecycle", "Tags")
        ],
        {"LocationConstraint": "ap-south-1"},
    ]


def test_table_settings_and_tags_use_every_page(tmp_path):
    other = TABLE.removesuffix("one") + "two"
    steps = [
        step("ListTables", {"TableNames": ["one"], "LastEvaluatedTableName": "one"}),
        step("ListTables", {"TableNames": ["two"]}, ExclusiveStartTableName="one"),
        step(
            "DescribeTable",
            {
                "Table": {
                    "TableName": "one",
                    "TableArn": TABLE,
                    "DeletionProtectionEnabled": True,
                    "SSEDescription": {
                        "Status": "ENABLED",
                        "SSEType": "KMS",
                        "KMSMasterKeyArn": KMS,
                    },
                    "AttributeDefinitions": [{"AttributeName": MARKER}],
                }
            },
            TableName="one",
        ),
        step(
            "DescribeContinuousBackups",
            {
                "ContinuousBackupsDescription": {
                    "ContinuousBackupsStatus": "ENABLED",
                    "PointInTimeRecoveryDescription": {
                        "PointInTimeRecoveryStatus": "ENABLED",
                        "RecoveryPeriodInDays": 21,
                    },
                }
            },
            TableName="one",
        ),
        step(
            "DescribeTimeToLive",
            {"TimeToLiveDescription": {"TimeToLiveStatus": "ENABLED", "AttributeName": MARKER}},
            TableName="one",
        ),
        step("ListTagsOfResource", {"Tags": TAGS, "NextToken": MARKER}, ResourceArn=TABLE),
        step(
            "ListTagsOfResource",
            {"Tags": [{"Key": "PCI", "Value": "PcI"}]},
            ResourceArn=TABLE,
            NextToken=MARKER,
        ),
        step(
            "DescribeTable",
            {
                "Table": {
                    "TableName": "two",
                    "TableArn": other,
                    "DeletionProtectionEnabled": None,
                    "SSEDescription": {
                        "Status": [],
                        "SSEType": "AES256",
                        "KMSMasterKeyArn": MARKER,
                    },
                }
            },
            TableName="two",
        ),
        step(
            "DescribeContinuousBackups",
            {
                "ContinuousBackupsDescription": {
                    "ContinuousBackupsStatus": "ENABLED",
                    "PointInTimeRecoveryDescription": {
                        "PointInTimeRecoveryStatus": "DISABLED",
                        "RecoveryPeriodInDays": "21",
                    },
                }
            },
            TableName="two",
        ),
        step(
            "DescribeTimeToLive",
            {"TimeToLiveDescription": {"TimeToLiveStatus": "DISABLED"}},
            TableName="two",
        ),
        step("ListTagsOfResource", {"Tags": []}, ResourceArn=other),
    ]
    root, raw = capture(tmp_path, "dynamodb", steps)
    saved = _saved(root, KEYS["dynamodb"])
    assert saved["status"] == "collected"
    assert saved["data"] == [
        {
            "TableName": "one",
            "TableArn": TABLE,
            "DeletionProtectionEnabled": True,
            "Encryption": {"Status": "ENABLED", "Algorithm": "KMS", "KmsKey": KMS},
            "Backups": {"ContinuousStatus": "ENABLED", "PitrStatus": "ENABLED", "RecoveryDays": 21},
            "TTL": {"Status": "ENABLED"},
            "Tags": [*SAVED_TAGS, {"Key": "pci", "Value": "pci"}],
        },
        {
            "TableName": "two",
            "TableArn": other,
            "Encryption": {"Algorithm": "AES256"},
            "Backups": {"ContinuousStatus": "ENABLED", "PitrStatus": "DISABLED"},
            "TTL": {"Status": "DISABLED"},
            "Tags": [],
        },
    ]
    assert raw[4]["response"] == {"TTL": {"Status": "ENABLED"}}
    assert raw[6]["params"] == {"ResourceArn": TABLE}
    assert raw[6]["response"] == {"Tags": [{"Key": "pci", "Value": "pci"}]}


def test_queue_settings_request_only_selected_attributes(tmp_path):
    attrs = ["KmsMasterKeyId", "SqsManagedSseEnabled", "MessageRetentionPeriod"]
    steps = [
        step("ListQueues", {"QueueUrls": [QUEUE], "NextToken": MARKER}, MaxResults=1000),
        step("ListQueues", {"QueueUrls": [], "NextToken": None}, MaxResults=1000, NextToken=MARKER),
        step(
            "GetQueueAttributes",
            {
                "Attributes": {
                    "SqsManagedSseEnabled": "true",
                    "MessageRetentionPeriod": "345600",
                    "Policy": MARKER,
                }
            },
            QueueUrl=QUEUE,
            AttributeNames=attrs,
        ),
        step("ListQueueTags", {"Tags": {t["Key"]: t["Value"] for t in TAGS}}, QueueUrl=QUEUE),
    ]
    root, raw = capture(tmp_path, "sqs", steps)
    assert _saved(root, KEYS["sqs"])["data"] == [
        {
            "QueueUrl": QUEUE,
            "SqsManagedSseEnabled": True,
            "Encrypted": True,
            "RetentionSeconds": 345600,
            "Tags": SAVED_TAGS,
        }
    ]
    assert raw[2]["response"] == {
        "SqsManagedSseEnabled": True,
        "Encrypted": True,
        "RetentionSeconds": 345600,
    }
    assert raw[3]["response"] == {"Tags": SAVED_TAGS}


def test_topic_settings_filter_attributes_and_archive_policy(tmp_path):
    def attr(key, value):
        return f"<entry><key>{key}</key><value>{value}</value></entry>"

    steps = [
        step(
            "ListTopics",
            sns(
                "ListTopics",
                f"<Topics><member><TopicArn>{TOPIC}</TopicArn></member></Topics><NextToken>{MARKER}</NextToken>",
            ),
        ),
        step("ListTopics", sns("ListTopics", "<Topics/>"), NextToken=MARKER),
        step(
            "GetTopicAttributes",
            sns(
                "GetTopicAttributes",
                "<Attributes>"
                + attr("TopicArn", TOPIC)
                + attr("KmsMasterKeyId", KMS)
                + attr("FifoTopic", "true")
                + attr(
                    "ArchivePolicy",
                    json.dumps({"MessageRetentionPeriod": "14", "Description": MARKER}),
                )
                + attr("Policy", MARKER)
                + "</Attributes>",
            ),
            TopicArn=TOPIC,
        ),
        step(
            "ListTagsForResource",
            sns(
                "ListTagsForResource",
                "<Tags>"
                + "".join(
                    f"<member><Key>{t['Key']}</Key><Value>{t['Value']}</Value></member>"
                    for t in TAGS
                )
                + "</Tags>",
            ),
            ResourceArn=TOPIC,
        ),
    ]
    root, raw = capture(tmp_path, "sns", steps)
    attrs = {
        "Encrypted": True,
        "KmsKey": KMS,
        "FifoTopic": True,
        "ArchiveEnabled": True,
        "ArchiveRetentionDays": 14,
    }
    assert _saved(root, KEYS["sns"])["data"] == [{"TopicArn": TOPIC, **attrs, "Tags": SAVED_TAGS}]
    assert [r["response"] for r in raw] == [
        {"Topics": [{"TopicArn": TOPIC}]},
        {"Topics": []},
        {"TopicArn": TOPIC, **attrs},
        {"Tags": SAVED_TAGS},
    ]


@pytest.mark.parametrize("mode", ["empty", "failed", "invalid", "bad_token", "repeat"])
def test_listing_is_atomic_per_region(tmp_path, mode):
    first = step("ListTables", {"TableNames": ["one"], "LastEvaluatedTableName": "one"})
    second_response = {"TableNames": ["two"]}
    if mode == "failed":
        second_response = {"__type": "AccessDeniedException", "message": MARKER}
    elif mode == "invalid":
        second_response["TableNames"] = [None]
    elif mode == "bad_token":
        second_response["LastEvaluatedTableName"] = []
    elif mode == "repeat":
        second_response["LastEvaluatedTableName"] = "one"
    empty = step("ListTables", {"TableNames": []})
    steps = (
        [empty]
        if mode == "empty"
        else [
            first,
            step(
                "ListTables",
                second_response,
                status=403 if mode == "failed" else 200,
                ExclusiveStartTableName="one",
            ),
        ]
    ) + [step("ListTables", {"TableNames": []}, region=WEST)]
    root, raw = capture(tmp_path, "dynamodb", steps, (EAST, WEST))
    saved = _saved(root, KEYS["dynamodb"])
    if mode == "empty":
        assert saved["status"] == "collected" and saved["data"] == []
    else:
        assert saved["status"] in {"error", "access_denied"} and saved["data"] is None
    assert _saved(root, KEYS["dynamodb"], WEST)["data"] == []
    assert all(r["params"] == {} for r in raw)


@pytest.mark.parametrize("mode", ["empty", "failed", "invalid"])
def test_bucket_listing_does_not_read_details_after_failed_or_invalid_page(tmp_path, mode):
    if mode == "empty":
        steps = [step("ListBuckets", bucket_listing(), **{"max-buckets": "1000"})]
    else:
        body = (
            f"<Error><Code>AccessDenied</Code><Message>{MARKER}</Message></Error>"
            if mode == "failed"
            else "<ListAllMyBucketsResult><Buckets><Bucket/></Buckets></ListAllMyBucketsResult>"
        )
        steps = [
            step("ListBuckets", bucket_listing("one", token=MARKER), **{"max-buckets": "1000"}),
            step(
                "ListBuckets",
                body,
                status=403 if mode == "failed" else 200,
                **{"max-buckets": "1000", "continuation-token": MARKER},
            ),
        ]
    root, raw = capture(tmp_path, "s3", steps)
    saved = _saved(root, KEYS["s3"], "global")
    if mode == "empty":
        assert saved["status"] == "collected" and saved["data"] == []
    else:
        assert saved["status"] in {"error", "access_denied"} and saved["data"] is None
        assert raw[-1]["status"] == "error" and raw[-1]["response"] is None


@pytest.mark.parametrize("failed", [False, True])
def test_failed_or_invalid_dynamodb_tag_page_invalidates_parent_region(tmp_path, failed):
    steps = [
        step("ListTables", {"TableNames": ["one"]}),
        step("DescribeTable", {"Table": {"TableName": "one", "TableArn": TABLE}}, TableName="one"),
        step("DescribeContinuousBackups", {"ContinuousBackupsDescription": {}}, TableName="one"),
        step("DescribeTimeToLive", {"TimeToLiveDescription": {}}, TableName="one"),
        step("ListTagsOfResource", {"Tags": TAGS, "NextToken": MARKER}, ResourceArn=TABLE),
        step(
            "ListTagsOfResource",
            {"__type": "AccessDeniedException", "message": MARKER}
            if failed
            else {"Tags": [{}, 42]},
            status=403 if failed else 200,
            ResourceArn=TABLE,
            NextToken=MARKER,
        ),
    ]
    root, raw = capture(tmp_path, "dynamodb", steps)
    saved = _saved(root, KEYS["dynamodb"])
    assert saved["status"] in {"error", "access_denied"} and saved["data"] is None
    assert raw[-1]["status"] == "error" and raw[-1]["response"] is None


@pytest.mark.parametrize(
    ("service", "operation", "params", "first", "last"),
    [
        (
            "sqs",
            "ListQueues",
            {"MaxResults": 1000},
            {"QueueUrls": [QUEUE], "NextToken": MARKER},
            {"QueueUrls": False},
        ),
        (
            "sns",
            "ListTopics",
            {},
            sns(
                "ListTopics",
                f"<Topics><member><TopicArn>{TOPIC}</TopicArn></member></Topics><NextToken>{MARKER}</NextToken>",
            ),
            sns("ListTopics", "<Topics><member/></Topics>"),
        ),
    ],
)
@pytest.mark.parametrize("failed", [False, True])
def test_queue_and_topic_failed_pages_never_count_as_complete(
    tmp_path, service, operation, params, first, last, failed
):
    if failed:
        last = (
            {"__type": "AccessDeniedException", "message": MARKER}
            if service == "sqs"
            else (
                "<ErrorResponse><Error><Code>AccessDenied</Code>"
                f"<Message>{MARKER}</Message></Error></ErrorResponse>"
            )
        )
    steps = [
        step(operation, first, **params),
        step(operation, last, status=403 if failed else 200, NextToken=MARKER, **params),
    ]
    root, raw = capture(tmp_path, service, steps)
    saved = _saved(root, KEYS[service])
    assert saved["status"] in {"error", "access_denied"} and saved["data"] is None
    assert raw[-1]["status"] == "error" and raw[-1]["response"] is None


def test_legacy_full_snapshot_loads_without_settings_and_reports_not_collected(tmp_path):
    ctx = CollectionContext(object(), ACCOUNT, regions=(EAST,))
    take_snapshot(tmp_path, ctx, collectors=())
    assert current_snapshot(tmp_path) is not None
    for service, key in KEYS.items():
        (source,), note = current_full_regional_sources(
            tmp_path,
            key,
            account_id=ACCOUNT,
            partition="aws",
            global_key=service == "s3",
        )
        assert note is None and source.status == "not_collected" and source.entry is None
