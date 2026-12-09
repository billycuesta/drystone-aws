"""Read minimal S3 configuration for trail destinations and account buckets."""

from functools import cache

from botocore.exceptions import ClientError

from drystone.audit.s3_destination_archive import (
    ACTIONS,
    BUCKET_POLICIES_COLLECTOR,
    BUCKET_POLICIES_KEY,
    BUCKET_POLICY_ACTIONS,
    LIST_BUCKETS,
    LOCATION,
    OBJECT_LOCK,
    POLICY,
    TRAIL_BUCKETS_KEY,
    VERSIONING,
    aws_error_code,
    bucket_name,
    project_read,
    read_error,
    response_error,
)
from drystone.collect.base import GLOBAL_REGION, CollectionContext, Collector, _build_entry
from drystone.collect.errors import classify_error
from drystone.core.evidence import CollectionStatus


def _pin_region(s3):
    def suppress_redirect(context, **kwargs):
        # Botocore's S3 redirector can issue an implicit HeadBucket without
        # ExpectedBucketOwner, or retry on an unconfirmed regional endpoint.
        context.setdefault("s3_redirect", {})["redirected"] = True

    s3.meta.events.register_last(
        "before-parameter-build.s3", suppress_redirect, unique_id="drystone-s3-pin-region"
    )
    return s3


def _read(operation, regional_client, region, params, *, method):
    try:
        client = regional_client(region)
        response = getattr(client, method)(**params)
    except ClientError as exc:
        status = read_error(
            operation,
            response_error(exc.response),
            exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"),
        )
        return {"status": status}
    except Exception:  # noqa: BLE001 - no opaque error text in destination evidence
        return {"status": "not readable from the audited account"}
    if (error := response_error(response)) is not None:
        return {"status": read_error(operation, error)}
    status, fields = project_read(operation, response)
    return {"status": status, **fields}


def _regional_clients(ctx):
    @cache
    def regional_client(region):
        return _pin_region(ctx.client("s3", region))

    return regional_client


def _locate_bucket(ctx, regional_client, bucket, hint, params):
    location = _read(LOCATION, regional_client, hint, params, method="get_bucket_location")
    region = location.pop("LocationConstraint", None)
    record = {"bucket": bucket, "status": location["status"], "location": location}
    if region is not None:
        record["region"] = region
        if region not in ctx.regions:
            record["status"] = "outside confirmed regions"
    return record


def _capture(ctx):
    # The recorder is unique to each persisted capture; session/clock cover direct runs.
    return (ctx.raw_recorder or ctx.session, ctx.account_id, ctx.partition, ctx.clock)


class TrailBucketDestinationsCollector(Collector):
    service = "s3"
    scope = "global"  # deduplicate shadow trails over the entire confirmed scope
    produces = {TRAIL_BUCKETS_KEY: ACTIONS}

    def __init__(self):
        self._capture = None
        self._buckets: dict[str, str] = {}

    def observe_trails(self, ctx, region, descriptions):
        """Receive the paired CloudTrail collector's existing DescribeTrails results."""
        capture = _capture(ctx)
        if capture != self._capture:
            self._buckets.clear()
            self._capture = capture
        for trail in descriptions:
            if (bucket := bucket_name(trail.get("S3BucketName"))) is not None:
                self._buckets.setdefault(bucket, region)

    def collect(self, ctx: CollectionContext):
        observed = self._capture == _capture(ctx)
        buckets = self._buckets
        self._buckets, self._capture = {}, None
        if not observed:
            yield _build_entry(
                ctx,
                key=TRAIL_BUCKETS_KEY,
                region=GLOBAL_REGION,
                status=CollectionStatus.error,
                data=None,
                api_calls=ACTIONS[:1],
                code="DependencyNotCollected",
                message="No CloudTrail descriptions were available in this capture.",
            )
            return
        regional_client = _regional_clients(ctx)
        records = [
            self._bucket(ctx, regional_client, bucket, hint)
            for bucket, hint in sorted(buckets.items())
            if hint in ctx.regions
        ]
        yield _build_entry(
            ctx,
            key=TRAIL_BUCKETS_KEY,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data=records,
            api_calls=ACTIONS if any("policy" in row for row in records) else ACTIONS[:1],
        )

    def _bucket(self, ctx, regional_client, bucket, hint):
        params = {"Bucket": bucket, "ExpectedBucketOwner": ctx.account_id}

        record = _locate_bucket(ctx, regional_client, bucket, hint, params)
        if record["status"] != "readable":
            return record
        region = record["region"]

        return {
            **record,
            "policy": _read(POLICY, regional_client, region, params, method="get_bucket_policy"),
            "versioning": _read(
                VERSIONING, regional_client, region, params, method="get_bucket_versioning"
            ),
            "object_lock": _read(
                OBJECT_LOCK, regional_client, region, params, method="get_object_lock_configuration"
            ),
        }


class BucketPoliciesCollector(Collector):
    service = BUCKET_POLICIES_COLLECTOR
    scope = "global"
    produces = {BUCKET_POLICIES_KEY: BUCKET_POLICY_ACTIONS}

    def collect(self, ctx: CollectionContext):
        client_for = _regional_clients(ctx)
        hint = ctx.regions[0] if ctx.regions else GLOBAL_REGION
        buckets, failure = self._list_buckets(client_for, hint)
        if failure is not None:
            status, code = failure
            yield _build_entry(
                ctx,
                key=BUCKET_POLICIES_KEY,
                region=GLOBAL_REGION,
                status=status,
                data=None,
                api_calls=BUCKET_POLICY_ACTIONS[:1],
                code=code,
                message=code,  # EvidenceEntry requires a message; never save the AWS text.
            )
            return

        records = []
        for bucket in sorted(buckets):
            params = {"Bucket": bucket, "ExpectedBucketOwner": ctx.account_id}
            row = _locate_bucket(ctx, client_for, bucket, hint, params)
            if row["status"] == "readable":
                row["policy"] = _read(
                    POLICY, client_for, row["region"], params, method="get_bucket_policy"
                )
            records.append(row)
        call_count = 3 if any("policy" in row for row in records) else 2 if records else 1
        yield _build_entry(
            ctx,
            key=BUCKET_POLICIES_KEY,
            region=GLOBAL_REGION,
            status=CollectionStatus.collected,
            data=records,
            api_calls=BUCKET_POLICY_ACTIONS[:call_count],
        )

    @staticmethod
    def _list_buckets(client_for, hint):
        names = set()
        try:
            client = client_for(hint)
            # ListBuckets is account-level and has no ExpectedBucketOwner parameter.
            for page in client.get_paginator("list_buckets").paginate(
                PaginationConfig={"PageSize": 1000}
            ):
                if (code := response_error(page)) is not None:
                    return set(), (CollectionStatus.error, code)
                status, fields = project_read(LIST_BUCKETS, page)
                if status != "readable":
                    return set(), (CollectionStatus.error, "MalformedBucketListing")
                names.update(row["Name"] for row in fields["Buckets"])
        except ClientError as exc:
            code = response_error(exc.response) or aws_error_code(None)
            return set(), (classify_error(exc), code)
        except Exception as exc:  # noqa: BLE001 - discard partial pages and opaque AWS text
            return set(), (CollectionStatus.error, aws_error_code(type(exc).__name__))
        return names, None
