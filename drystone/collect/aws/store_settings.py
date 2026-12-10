"""Read store settings and closed classification hints without accessing stored data."""

from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from drystone.audit.store_settings_archive import (
    ACTIONS,
    BUCKET_COLLECTOR,
    BUCKETS,
    PRODUCES,
    QUEUE_ATTRIBUTES,
    QUEUE_COLLECTOR,
    QUEUES,
    TABLE_COLLECTOR,
    TABLES,
    TOPIC_COLLECTOR,
    TOPICS,
    MalformedStoreResponse,
    absent_settings,
    next_token,
    project_settings,
    safe_error,
)
from drystone.collect.aws.s3 import _regional_clients
from drystone.collect.base import GLOBAL_REGION, Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus


class _Read:
    def __init__(self):
        self.actions = {}

    def list(self, operation, pages, member, identifier=None):
        self.actions[ACTIONS[operation]] = None
        result, seen, tokens = [], set(), set()
        for page in pages:
            rows = project_settings(operation, page)[member]
            token = next_token(operation, page)
            if token and token in tokens:
                raise MalformedStoreResponse
            if token:
                tokens.add(token)
            for row in rows:
                identity = identifier(row) if identifier else row
                if identity in seen:
                    if member == "Tags":
                        continue
                    raise MalformedStoreResponse
                seen.add(identity)
                result.append(row)
        return result

    def one(self, operation, call):
        self.actions[ACTIONS[operation]] = None
        try:
            return project_settings(operation, call())
        except ClientError as exc:
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if (absent := absent_settings(operation, error_code(exc), status)) is not None:
                return absent
            raise


def _entry(ctx, region, key, read, *args):
    capture = _Read()
    try:
        data = read(*args, capture)
    except Exception as exc:  # noqa: BLE001 - discard incomplete regional evidence and opaque AWS text
        code = (
            "MalformedStoreResponse"
            if isinstance(exc, MalformedStoreResponse)
            else safe_error(error_code(exc))
        )
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=classify_error(exc),
            data=None,
            api_calls=tuple(capture.actions),
            code=code,
            message=code,
        )
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=CollectionStatus.collected,
        data=data,
        api_calls=tuple(capture.actions),
    )


class BucketSettingsCollector(Collector):
    service = BUCKET_COLLECTOR
    scope = "global"
    produces = {BUCKETS: PRODUCES[BUCKETS]}

    def collect(self, ctx):
        yield _entry(ctx, GLOBAL_REGION, BUCKETS, self._buckets, ctx)

    @staticmethod
    def _buckets(ctx, read):
        client_for = _regional_clients(ctx)
        hint = ctx.regions[0] if ctx.regions else GLOBAL_REGION
        client = client_for(hint)
        listing = read.list(
            "ListBuckets",
            client.get_paginator("list_buckets").paginate(PaginationConfig={"PageSize": 1000}),
            "Buckets",
            lambda row: row["Name"],
        )
        return [
            _bucket(ctx, client_for, hint, read, bucket)
            for bucket in sorted(record["Name"] for record in listing)
        ]


def _bucket(ctx, client_for, hint, read, bucket):
    params = {"Bucket": bucket, "ExpectedBucketOwner": ctx.account_id}
    client = client_for(hint)
    region = read.one("GetBucketLocation", lambda: client.get_bucket_location(**params))[
        "LocationConstraint"
    ]
    row = {"Bucket": bucket, "Region": region}
    if region not in ctx.regions:
        return {**row, "Coverage": "outside_confirmed_regions"}
    client = client_for(region)
    row.update(read.one("GetBucketEncryption", lambda: client.get_bucket_encryption(**params)))
    row.update(read.one("GetBucketVersioning", lambda: client.get_bucket_versioning(**params)))
    row.update(
        read.one(
            "GetObjectLockConfiguration", lambda: client.get_object_lock_configuration(**params)
        )
    )
    row.update(
        read.one(
            "GetBucketLifecycleConfiguration",
            lambda: client.get_bucket_lifecycle_configuration(**params),
        )
    )
    row.update(read.one("GetBucketTagging", lambda: client.get_bucket_tagging(**params)))
    return row


def _tables(ctx, region, read):
    client = ctx.client("dynamodb", region)
    names = read.list("ListTables", client.get_paginator("list_tables").paginate(), "TableNames")
    rows = []
    for name in sorted(names):
        arn = f"arn:{ctx.partition}:dynamodb:{region}:{ctx.account_id}:table/{name}"
        row = read.one("DescribeTable", lambda name=name: client.describe_table(TableName=name))
        if row.get("TableName") != name or row.get("TableArn") != arn:
            raise MalformedStoreResponse
        row.update(
            read.one(
                "DescribeContinuousBackups",
                lambda name=name: client.describe_continuous_backups(TableName=name),
            )
        )
        row.update(
            read.one(
                "DescribeTimeToLive", lambda name=name: client.describe_time_to_live(TableName=name)
            )
        )
        row["Tags"] = read.list(
            "ListTagsOfResource",
            client.get_paginator("list_tags_of_resource").paginate(ResourceArn=arn),
            "Tags",
            lambda tag: (tag["Key"], tag["Value"]),
        )
        rows.append(row)
    return rows


def _scoped_queue(url, account_id, region):
    parsed = urlsplit(url)
    host = parsed.hostname.split(".")
    return parsed.path.split("/")[1] == account_id and (
        region in host or (host[0] == "queue" and region == "us-east-1")
    )


def _queues(ctx, region, read):
    client = ctx.client("sqs", region)
    urls = read.list(
        "ListQueues",
        client.get_paginator("list_queues").paginate(PaginationConfig={"PageSize": 1000}),
        "QueueUrls",
    )
    if not all(_scoped_queue(url, ctx.account_id, region) for url in urls):
        raise MalformedStoreResponse
    rows = []
    for url in sorted(urls):
        attrs = read.one(
            "GetQueueAttributes",
            lambda url=url: client.get_queue_attributes(
                QueueUrl=url,
                AttributeNames=list(QUEUE_ATTRIBUTES),
            ),
        )
        tags = read.one("ListQueueTags", lambda url=url: client.list_queue_tags(QueueUrl=url))
        rows.append({"QueueUrl": url, **attrs, **tags})
    return rows


def _topics(ctx, region, read):
    client = ctx.client("sns", region)
    topics = read.list(
        "ListTopics",
        client.get_paginator("list_topics").paginate(),
        "Topics",
        lambda row: row["TopicArn"],
    )
    if not all(
        topic["TopicArn"].startswith(f"arn:{ctx.partition}:sns:{region}:{ctx.account_id}:")
        for topic in topics
    ):
        raise MalformedStoreResponse
    rows = []
    for arn in sorted(topic["TopicArn"] for topic in topics):
        attrs = read.one(
            "GetTopicAttributes", lambda arn=arn: client.get_topic_attributes(TopicArn=arn)
        )
        if attrs.get("TopicArn") != arn:
            raise MalformedStoreResponse
        tags = read.one(
            "ListTagsForResource", lambda arn=arn: client.list_tags_for_resource(ResourceArn=arn)
        )
        rows.append({**attrs, **tags})
    return rows


class _RegionalSettingsCollector(Collector):
    def collect(self, ctx):
        (key,) = self.produces
        for region in ctx.regions:
            yield _entry(ctx, region, key, self._read, ctx, region)


class TableSettingsCollector(_RegionalSettingsCollector):
    service = TABLE_COLLECTOR
    produces = {TABLES: PRODUCES[TABLES]}
    _read = staticmethod(_tables)


class QueueSettingsCollector(_RegionalSettingsCollector):
    service = QUEUE_COLLECTOR
    produces = {QUEUES: PRODUCES[QUEUES]}
    _read = staticmethod(_queues)


class TopicSettingsCollector(_RegionalSettingsCollector):
    service = TOPIC_COLLECTOR
    produces = {TOPICS: PRODUCES[TOPICS]}
    _read = staticmethod(_topics)
