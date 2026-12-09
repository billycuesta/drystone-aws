"""Allowlist storage configuration reads; never archive backup or object data."""

import re
from collections.abc import Mapping

from drystone.audit.network_path_archive import _project, aws_error_code
from drystone.audit.s3_destination_archive import LOCATION, bucket_name, bucket_region, project_read

BLOCK = "GetPublicAccessBlock"
BLOCK_FLAGS = ("BlockPublicPolicy", "RestrictPublicBuckets", "BlockPublicAcls", "IgnorePublicAcls")
ACL = "GetBucketAcl"
WEBSITE = "GetBucketWebsite"
LIST_BUCKETS = "ListBuckets"
LIST_POINTS = "ListAccessPoints"
GET_POINT = "GetAccessPoint"

ACCOUNT_BLOCK = "s3/account_public_access_block"
BUCKET_ACCESS = "s3/bucket_public_access"
ACCESS_POINTS = "s3/access_points"
EBS = "ec2/snapshot_sharing"
AMIS = "ec2/image_sharing"
RDS = "rds/snapshot_sharing"
CLUSTERS = "rds/cluster_snapshot_sharing"

# (service, listing operation) -> (member, identifier, per-resource read)
BACKUPS = {
    ("ec2", "DescribeSnapshots"): ("Snapshots", "SnapshotId", "DescribeSnapshotAttribute"),
    ("ec2", "DescribeImages"): ("Images", "ImageId", "DescribeImageAttribute"),
    ("rds", "DescribeDBSnapshots"): (
        "DBSnapshots",
        "DBSnapshotIdentifier",
        "DescribeDBSnapshotAttributes",
    ),
    ("rds", "DescribeDBClusterSnapshots"): (
        "DBClusterSnapshots",
        "DBClusterSnapshotIdentifier",
        "DescribeDBClusterSnapshotAttributes",
    ),
}
_ATTRIBUTES = {api: identity for _, identity, api in BACKUPS.values()}

OPERATIONS = frozenset(
    [("s3_public_access", "s3", op) for op in (BLOCK, ACL, WEBSITE, LIST_BUCKETS, LOCATION)]
    + [("s3_public_access", "s3control", BLOCK)]
    + [("s3_access_points", "s3control", op) for op in (LIST_POINTS, GET_POINT)]
    + [
        ("backup_sharing", service, op)
        for (service, listing), (_, _, attr) in BACKUPS.items()
        for op in (listing, attr)
    ]
)


class MalformedStorageResponse(ValueError):
    """The response cannot serve as complete storage evidence."""


def _mapping(value):
    if not isinstance(value, Mapping) or "Error" in value:
        raise MalformedStorageResponse
    return value


def _list(value):
    if not isinstance(value, list):
        raise MalformedStorageResponse
    return value


def _text(value):
    if not isinstance(value, str) or not value:
        raise MalformedStorageResponse
    return value


def block_settings(value):
    return (
        {key: value[key] for key in BLOCK_FLAGS}
        if isinstance(value, Mapping) and all(type(value.get(key)) is bool for key in BLOCK_FLAGS)
        else None
    )


def _points(row):
    row = _mapping(row)
    name = _text(row.get("Name"))
    network = row.get("NetworkOrigin")
    if not isinstance(network, str) or network not in ("Internet", "VPC"):
        raise MalformedStorageResponse
    return {"Name": name, "Bucket": _text(row.get("Bucket")), "NetworkOrigin": network}


def _grant(row):
    row = _mapping(row)
    grantee = _mapping(row.get("Grantee"))
    kind = _text(grantee.get("Type"))
    result = {"Type": kind}
    if kind == "Group":
        result["URI"] = _text(grantee.get("URI"))
    elif kind not in ("CanonicalUser", "AmazonCustomerByEmail"):
        raise MalformedStorageResponse
    permission = _text(row.get("Permission"))
    if permission not in ("FULL_CONTROL", "READ", "WRITE", "READ_ACP", "WRITE_ACP"):
        raise MalformedStorageResponse
    return {"Grantee": result, "Permission": permission}


def is_account(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9]{12}", value) is not None


def _shares(response, operation):
    if operation.startswith("DescribeDB"):
        field = operation.removeprefix("Describe")
        attributes = _mapping(response.get(f"{field}Result")).get(field)
        values = []
        for row in _list(attributes):
            if _text(_mapping(row).get("AttributeName")) == "restore":
                values.extend(_list(row.get("AttributeValues")))
        if any(value != "all" and not is_account(value) for value in values):
            raise MalformedStorageResponse
    else:
        field = (
            "CreateVolumePermissions"
            if operation == "DescribeSnapshotAttribute"
            else "LaunchPermissions"
        )
        values = []
        for row in _list(response.get(field)):
            row = _mapping(row)
            if row.get("Group") == "all":
                values.append("all")
            elif is_account(row.get("UserId")):
                values.append(row["UserId"])
            elif operation == "DescribeImageAttribute" and any(
                isinstance(row.get(key), str) and row[key].startswith("arn:")
                for key in ("OrganizationArn", "OrganizationalUnitArn")
            ):
                # These are neither public nor individual account shares.
                continue
            else:
                raise MalformedStorageResponse
    return sorted(set(values))


def listing_member(service, operation):
    if operation == LIST_BUCKETS:
        return "Buckets", "ContinuationToken"
    if operation == LIST_POINTS:
        return "AccessPointList", "NextToken"
    return BACKUPS[service, operation][0], "Marker" if service == "rds" else "NextToken"


def _bucket(row):
    row = _mapping(row)
    name = bucket_name(row.get("Name"))
    if name is None:
        raise MalformedStorageResponse
    region = bucket_region(row.get("BucketRegion"))
    return {"Name": name, **({"BucketRegion": region} if region is not None else {})}


def project_read_response(service, operation, response):
    response = _mapping(response)
    if operation in (LIST_BUCKETS, LIST_POINTS) or (service, operation) in BACKUPS:
        member, token = listing_member(service, operation)
        rows = _list(response.get(member))
        if operation == LIST_BUCKETS:
            result = [_bucket(row) for row in rows]
        elif operation == LIST_POINTS:
            result = [_points(row) for row in rows]
        else:
            _, identity, _ = BACKUPS[service, operation]
            result = [{identity: _text(_mapping(row).get(identity))} for row in rows]
        next_token = response.get(token)
        return {
            member: result,
            **({token: _text(next_token)} if next_token not in (None, "") else {}),
        }
    if operation in _ATTRIBUTES:
        return {"Shares": _shares(response, operation)}
    if operation in (BLOCK, GET_POINT):
        block = block_settings(response.get("PublicAccessBlockConfiguration"))
        if block is None:
            raise MalformedStorageResponse
        return {"PublicAccessBlock": block}
    if operation == LOCATION:
        status, fields = project_read(operation, response)
        if status != "readable":
            raise MalformedStorageResponse
        return {"Region": fields["LocationConstraint"]}
    if operation == ACL:
        return {"Grants": [_grant(row) for row in _list(response.get("Grants"))]}
    if operation == WEBSITE:
        if not any(
            isinstance(response.get(field), Mapping)
            for field in ("IndexDocument", "RedirectAllRequestsTo", "ErrorDocument")
        ):
            raise MalformedStorageResponse
        return {"Website": True}
    raise MalformedStorageResponse


def project_archive(service, operation, *, params, response, error, http_status):
    if operation in (LIST_BUCKETS, LIST_POINTS) or (service, operation) in BACKUPS:
        _, token = listing_member(service, operation)
        fields = dict.fromkeys(
            (
                token,
                "MaxBuckets",
                "MaxRecords",
                "MaxResults",
                "AccountId",
                "SnapshotType",
                "IncludeDisabled",
            )
        )
        fields.update(OwnerIds=[None], Owners=[None])
    elif operation in _ATTRIBUTES:
        fields = dict.fromkeys((_ATTRIBUTES[operation], "Attribute"))
    elif service == "s3control":
        fields = dict.fromkeys(("AccountId", "Name"))
    else:
        fields = dict.fromkeys(("Bucket", "ExpectedBucketOwner"))
    params = _project(params or {}, fields)
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": aws_error_code(code)}, "error"
    try:
        projected = project_read_response(service, operation, response)
    except MalformedStorageResponse:
        return params, None, None, "partial"
    return params, projected, None, "success"
