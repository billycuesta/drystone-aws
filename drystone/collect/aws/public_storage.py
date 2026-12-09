"""Collect S3 metadata and public sharing configuration for account-owned backups."""

from botocore.exceptions import ClientError

from drystone.audit.public_storage_archive import (
    ACCESS_POINTS,
    ACCOUNT_BLOCK,
    ACL,
    AMIS,
    BACKUPS,
    BLOCK,
    BLOCK_FLAGS,
    BUCKET_ACCESS,
    CLUSTERS,
    EBS,
    GET_POINT,
    LIST_BUCKETS,
    LIST_POINTS,
    LOCATION,
    RDS,
    WEBSITE,
    MalformedStorageResponse,
    listing_member,
    project_read_response,
)
from drystone.collect.aws.network_connections import child, entry
from drystone.collect.aws.s3 import _regional_clients
from drystone.collect.base import GLOBAL_REGION, Collector
from drystone.collect.errors import error_code

BACKUP_LISTS = {
    EBS: ("ec2", "DescribeSnapshots"),
    AMIS: ("ec2", "DescribeImages"),
    RDS: ("rds", "DescribeDBSnapshots"),
    CLUSTERS: ("rds", "DescribeDBClusterSnapshots"),
}


def _listed(service, operation, pages):
    member, _ = listing_member(service, operation)
    rows = []
    for page in pages:
        rows.extend(project_read_response(service, operation, page)[member])
    return rows


def _read(service, operation, field, call):
    try:
        response = call()
    except ClientError as exc:
        code = error_code(exc)
        if operation == BLOCK and code == "NoSuchPublicAccessBlockConfiguration":
            return dict.fromkeys(BLOCK_FLAGS, False), "verified_absence"
        if operation == WEBSITE and code == "NoSuchWebsiteConfiguration":
            return False, "verified_absence"
        raise
    return project_read_response(service, operation, response)[field], "collected"


class S3PublicAccessCollector(Collector):
    service = "s3_public_access"
    scope = "global"
    produces = {
        ACCOUNT_BLOCK: ("s3:GetAccountPublicAccessBlock",),
        BUCKET_ACCESS: (
            "s3:ListAllMyBuckets",
            "s3:GetBucketLocation",
            "s3:GetBucketPublicAccessBlock",
            "s3:GetBucketAcl",
            "s3:GetBucketWebsite",
        ),
    }

    def collect(self, ctx):
        yield entry(
            ctx, GLOBAL_REGION, ACCOUNT_BLOCK, self.produces[ACCOUNT_BLOCK], self._account, ctx
        )
        yield entry(
            ctx, GLOBAL_REGION, BUCKET_ACCESS, self.produces[BUCKET_ACCESS], self._buckets, ctx
        )

    @staticmethod
    def _account(ctx):
        value, status = _read(
            "s3control",
            BLOCK,
            "PublicAccessBlock",
            lambda: ctx.client("s3control", GLOBAL_REGION).get_public_access_block(
                AccountId=ctx.account_id
            ),
        )
        return {**value, "Status": status}

    @staticmethod
    def _buckets(ctx):
        # List only account-owned buckets once. Older responses without BucketRegion
        # need a location read, but per-bucket settings are only read in confirmed regions.
        clients = _regional_clients(ctx)
        hint = min(ctx.regions, default=GLOBAL_REGION)
        rows = _listed(
            "s3",
            LIST_BUCKETS,
            clients(hint)
            .get_paginator("list_buckets")
            .paginate(PaginationConfig={"PageSize": 1000}),
        )
        return [S3PublicAccessCollector._bucket(ctx, clients, hint, row) for row in rows]

    @staticmethod
    def _bucket(ctx, clients, hint, bucket):
        row = {"Name": bucket["Name"]}
        params = {"Bucket": row["Name"], "ExpectedBucketOwner": ctx.account_id}
        if region := bucket.get("BucketRegion"):
            row.update(Region=region, RegionStatus="collected")
        else:
            child(
                row,
                "Region",
                _read,
                "s3",
                LOCATION,
                "Region",
                lambda: clients(hint).get_bucket_location(**params),
            )
        if row.get("Region") not in ctx.regions:
            return row
        client = clients(row["Region"])
        child(
            row,
            "PublicAccessBlock",
            _read,
            "s3",
            BLOCK,
            "PublicAccessBlock",
            lambda: client.get_public_access_block(**params),
        )
        child(row, "Grants", _read, "s3", ACL, "Grants", lambda: client.get_bucket_acl(**params))
        child(
            row,
            "Website",
            _read,
            "s3",
            WEBSITE,
            "Website",
            lambda: client.get_bucket_website(**params),
        )
        return row


class S3AccessPointsCollector(Collector):
    service = "s3_access_points"
    produces = {ACCESS_POINTS: (f"s3:{LIST_POINTS}", f"s3:{GET_POINT}")}

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(
                ctx, region, ACCESS_POINTS, self.produces[ACCESS_POINTS], self._points, ctx, region
            )

    @staticmethod
    def _points(ctx, region):
        client = ctx.client("s3control", region)
        params = {"AccountId": ctx.account_id}
        rows, seen = [], set()
        while True:  # ListAccessPoints has no botocore paginator.
            page = project_read_response(
                "s3control", LIST_POINTS, client.list_access_points(**params)
            )
            rows.extend(page["AccessPointList"])
            if not (token := page.get("NextToken")):
                break
            if token in seen:
                raise MalformedStorageResponse
            seen.add(token)
            params["NextToken"] = token
        for row in rows:
            child(
                row,
                "PublicAccessBlock",
                _read,
                "s3control",
                GET_POINT,
                "PublicAccessBlock",
                lambda name=row["Name"]: client.get_access_point(
                    AccountId=ctx.account_id, Name=name
                ),
            )
        return rows


class BackupSharingCollector(Collector):
    service = "backup_sharing"
    produces = {
        key: (f"{service}:{listing}", f"{service}:{BACKUPS[service, listing][2]}")
        for key, (service, listing) in BACKUP_LISTS.items()
    }

    def collect(self, ctx):
        for region in ctx.regions:
            for key, actions in self.produces.items():
                yield entry(ctx, region, key, actions, self._backups, ctx, region, key)

    @staticmethod
    def _backups(ctx, region, key):
        service, operation = BACKUP_LISTS[key]
        _, identifier, attribute = BACKUPS[service, operation]
        client = ctx.client(service, region)
        if key == EBS:
            pages = client.get_paginator("describe_snapshots").paginate(
                OwnerIds=["self"], PaginationConfig={"PageSize": 1000}
            )
        elif key == AMIS:
            pages = client.get_paginator("describe_images").paginate(
                Owners=["self"], IncludeDisabled=True, PaginationConfig={"PageSize": 1000}
            )
        elif key == RDS:
            pages = client.get_paginator("describe_db_snapshots").paginate(SnapshotType="manual")
        else:
            pages = client.get_paginator("describe_db_cluster_snapshots").paginate(
                SnapshotType="manual"
            )
        rows = _listed(service, operation, pages)

        def read(ident):
            if key == EBS:
                return client.describe_snapshot_attribute(
                    SnapshotId=ident, Attribute="createVolumePermission"
                )
            if key == AMIS:
                return client.describe_image_attribute(ImageId=ident, Attribute="launchPermission")
            if key == RDS:
                return client.describe_db_snapshot_attributes(DBSnapshotIdentifier=ident)
            return client.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=ident)

        for row in rows:
            child(
                row,
                "Shares",
                _read,
                service,
                attribute,
                "Shares",
                lambda ident=row[identifier]: read(ident),
            )
        return rows
