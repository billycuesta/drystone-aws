"""Read only owner-checked S3 replication configuration."""

from botocore.exceptions import ClientError

from drystone.audit.bucket_replication_archive import (
    ABSENT,
    ACTIONS,
    COLLECTOR,
    KEY,
    LIST_BUCKETS,
    LOCATION,
    REPLICATION,
    MalformedReplicationResponse,
    project_response,
    safe_code,
)
from drystone.collect.aws.s3 import _regional_clients
from drystone.collect.base import GLOBAL_REGION, Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus


class BucketReplicationCollector(Collector):
    service = COLLECTOR
    scope = "global"
    produces = {KEY: ACTIONS}

    def collect(self, ctx):
        clients = _regional_clients(ctx)
        hint = ctx.regions[0] if ctx.regions else GLOBAL_REGION
        used = dict.fromkeys(ACTIONS[:1])
        try:
            client = clients(hint)
            names, tokens = set(), set()
            for page in client.get_paginator("list_buckets").paginate(
                PaginationConfig={"PageSize": 1000}
            ):
                for bucket in project_response(LIST_BUCKETS, page)["Buckets"]:
                    name = bucket["Name"]
                    if name in names:
                        raise MalformedReplicationResponse
                    names.add(name)
                if token := page.get("ContinuationToken"):
                    if token in tokens:
                        raise MalformedReplicationResponse
                    tokens.add(token)
            rows = []
            for name in sorted(names):
                params = {"Bucket": name, "ExpectedBucketOwner": ctx.account_id}
                used[ACTIONS[1]] = None
                region = project_response(LOCATION, client.get_bucket_location(**params))[
                    "LocationConstraint"
                ]
                row = {"Bucket": name, "Region": region}
                if region in ctx.regions:
                    used[ACTIONS[2]] = None
                    regional = clients(region)
                    try:
                        result = regional.get_bucket_replication(**params)
                    except ClientError as exc:
                        if (
                            error_code(exc) != ABSENT
                            or exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 404
                        ):
                            raise
                        row["Rules"] = []
                    else:
                        row.update(project_response(REPLICATION, result))
                rows.append(row)
        except Exception as exc:  # noqa: BLE001 - discard incomplete capture and opaque error text
            code = (
                "MalformedReplicationResponse"
                if isinstance(exc, MalformedReplicationResponse)
                else safe_code(error_code(exc))
            )
            yield _build_entry(
                ctx,
                key=KEY,
                region=GLOBAL_REGION,
                status=classify_error(exc),
                data=None,
                api_calls=tuple(used),
                code=code,
                message=code,
            )
        else:
            yield _build_entry(
                ctx,
                key=KEY,
                region=GLOBAL_REGION,
                status=CollectionStatus.collected,
                data=rows,
                api_calls=tuple(used),
            )
