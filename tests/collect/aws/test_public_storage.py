"""Exercise the metadata-only storage operations with real botocore and stubbed HTTP."""

import json
from functools import partial
from urllib.parse import parse_qs, urlsplit

import boto3
from botocore.awsrequest import AWSResponse

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_network_path_evidence import MARKER
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession


def run(tmp_path, services, respond, *regions):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for service in services:
        for region in regions:
            client = clients[service, region] = session.client(service, region_name=region)
            client.meta.events.register("before-send", partial(respond, service, region))
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=regions)
    collectors = [
        c
        for c in default_collectors()
        if c.service in ("s3_public_access", "s3_access_points", "backup_sharing")
        and any(key.split("/")[0] in services for key in c.produces)
    ]
    assert collectors, "missing storage collectors"
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    return tmp_path / "snapshots" / result.name


def response(request, body, status=200):
    return AWSResponse(request.url, status, {}, Body(body.encode()))


def test_owned_backups_paginate_and_record_gaps_without_archiving_extra_fields(tmp_path):
    calls = []

    def respond(service, region, request, **_):
        query = parse_qs(request.body)
        op = query.pop("Action")[0]
        calls.append((op, query))
        if op == "DescribeSnapshots":
            assert query["Owner.1"] == ["self"]
            if "NextToken" in query:
                assert query["NextToken"] == ["second"]
                payload = (
                    "<snapshotSet><item><snapshotId>snap-denied</snapshotId></item>"
                    "<item><snapshotId>snap-private</snapshotId></item></snapshotSet>"
                )
            else:
                payload = (
                    "<nextToken>second</nextToken><snapshotSet><item><snapshotId>snap-all</snapshotId>"
                    f"<description>{MARKER}</description></item></snapshotSet>"
                )
        elif op == "DescribeSnapshotAttribute":
            assert query["Attribute"] == ["createVolumePermission"]
            if query["SnapshotId"] == ["snap-denied"]:
                return response(
                    request,
                    "<Response><Errors><Error><Code>UnauthorizedOperation</Code>"
                    f"<Message>{MARKER}</Message></Error></Errors></Response>",
                    403,
                )
            if query["SnapshotId"] == ["snap-private"]:
                payload = "<createVolumePermission/>"
            else:
                payload = (
                    "<createVolumePermission><item><group>all</group></item>"
                    "</createVolumePermission>"
                )
        elif op == "DescribeImages":
            assert query["Owner.1"] == ["self"]
            payload = "<imagesSet><item><imageId>ami-one</imageId></item></imagesSet>"
        elif op == "DescribeImageAttribute":
            assert query["Attribute"] == ["launchPermission"]
            payload = (
                "<launchPermission><item><userId>210987654321</userId></item></launchPermission>"
            )
        elif op in ("DescribeDBSnapshots", "DescribeDBClusterSnapshots"):
            assert query["SnapshotType"] == ["manual"]
            kind = "DBClusterSnapshot" if "Cluster" in op else "DBSnapshot"
            payload = (
                f"<{kind}s><{kind}><{kind}Identifier>db-one</{kind}Identifier></{kind}></{kind}s>"
            )
        else:
            kind = "DBClusterSnapshot" if "Cluster" in op else "DBSnapshot"
            assert query[f"{kind}Identifier"] == ["db-one"]
            field = f"{kind}Attributes"
            payload = (
                f"<{field}Result><{field}><{kind}Attribute><AttributeName>restore</AttributeName>"
                "<AttributeValues><AttributeValue>all</AttributeValue></AttributeValues>"
                f"</{kind}Attribute></{field}></{field}Result>"
            )
        return response(
            request,
            f"<{op}Response><{op}Result>{payload}</{op}Result></{op}Response>"
            if service == "rds"
            else f"<{op}Response>{payload}</{op}Response>",
        )

    root = run(tmp_path, ("ec2", "rds"), respond, EAST)
    assert sum(op == "DescribeSnapshots" for op, _ in calls) == 2
    rows = {r["SnapshotId"]: r for r in _saved(root, "ec2/snapshot_sharing")["data"]}
    assert rows["snap-all"]["Shares"] == ["all"]
    assert rows["snap-denied"]["SharesStatus"] == "access_denied"
    assert rows["snap-private"]["Shares"] == []
    assert _saved(root, "ec2/image_sharing")["data"][0]["Shares"] == ["210987654321"]
    assert _saved(root, "rds/snapshot_sharing")["data"][0]["Shares"] == ["all"]
    assert _saved(root, "rds/cluster_snapshot_sharing")["data"][0]["Shares"] == ["all"]
    assert MARKER not in json.dumps(
        [
            _archive(root, "ec2", "DescribeSnapshotAttribute"),
            _archive(root, "ec2", "DescribeSnapshots"),
            rows,
        ]
    )


BPA = (
    "<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls>"
    "<IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy>"
    "<RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>"
)


def test_s3_once_region_scoped_pagination_and_projection(tmp_path):
    calls = []

    def respond(service, region, request, **_):
        url = urlsplit(request.url)
        query = parse_qs(url.query, keep_blank_values=True)
        calls.append((service, region, url.path, query))
        if service == "s3control":
            if url.path.endswith("/publicAccessBlock"):
                assert request.headers["x-amz-account-id"] in (ACCOUNT, ACCOUNT.encode())
                return response(request, BPA)
            if url.path.endswith("/point-one"):
                return response(
                    request,
                    "<GetAccessPointResult><Name>point-one</Name><Bucket>east-bucket</Bucket>"
                    f"<NetworkOrigin>VPC</NetworkOrigin>{BPA}<Alias>{MARKER}</Alias>"
                    "</GetAccessPointResult>",
                )
            if region == WEST and "nextToken" in query:
                assert query["nextToken"] == ["more"]
                return response(
                    request,
                    f"<Error><Code>AccessDenied</Code><Message>{MARKER}</Message></Error>",
                    403,
                )
            if region == WEST:
                return response(
                    request,
                    "<ListAccessPointsResult><NextToken>more</NextToken><AccessPointList>"
                    "<AccessPoint><Name>point-untrusted</Name><Bucket>east-bucket</Bucket>"
                    "<NetworkOrigin>Internet</NetworkOrigin></AccessPoint>"
                    "</AccessPointList></ListAccessPointsResult>",
                )
            return response(
                request,
                "<ListAccessPointsResult><AccessPointList><AccessPoint><Name>point-one</Name>"
                "<Bucket>east-bucket</Bucket><NetworkOrigin>VPC</NetworkOrigin></AccessPoint>"
                "</AccessPointList></ListAccessPointsResult>",
            )
        if "max-buckets" in query:
            if "continuation-token" in query:
                assert query["continuation-token"] == ["second"]
                return response(
                    request,
                    "<ListAllMyBucketsResult><Buckets><Bucket><Name>outside-bucket</Name>"
                    "<BucketRegion>ap-south-1</BucketRegion></Bucket></Buckets>"
                    "</ListAllMyBucketsResult>",
                )
            return response(
                request,
                "<ListAllMyBucketsResult><Buckets><Bucket><Name>east-bucket</Name></Bucket>"
                "</Buckets><ContinuationToken>second</ContinuationToken></ListAllMyBucketsResult>",
            )
        assert request.headers["x-amz-expected-bucket-owner"] in (ACCOUNT, ACCOUNT.encode())
        assert "east-bucket" in request.url
        if "location" in query:
            return response(request, "<LocationConstraint/>")
        assert region == EAST
        if "acl" in query:
            return response(
                request,
                '<AccessControlPolicy xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                f"<Owner><DisplayName>{MARKER}</DisplayName></Owner><AccessControlList><Grant>"
                '<Grantee xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers'
                "</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList>"
                "</AccessControlPolicy>",
            )
        if "publicAccessBlock" in query:
            return response(
                request, "<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>", 404
            )
        assert "website" in query
        return response(
            request,
            f"<WebsiteConfiguration><IndexDocument><Suffix>{MARKER}</Suffix></IndexDocument>"
            "</WebsiteConfiguration>",
        )

    root = run(tmp_path, ("s3", "s3control"), respond, EAST, WEST)
    assert sum(path.endswith("/publicAccessBlock") for _, _, path, _ in calls) == 1
    assert (
        _saved(root, "s3/account_public_access_block", "global")["data"]["IgnorePublicAcls"] is True
    )
    east, outside = _saved(root, "s3/bucket_public_access", "global")["data"]
    assert east["Website"] is True and east["Grants"][0]["Grantee"]["Type"] == "Group"
    assert east["PublicAccessBlockStatus"] == "verified_absence"
    assert outside["Region"] == "ap-south-1" and "Grants" not in outside
    assert (
        _saved(root, "s3/access_points", EAST)["data"][0]["PublicAccessBlock"][
            "RestrictPublicBuckets"
        ]
        is True
    )
    failed = _saved(root, "s3/access_points", WEST)
    assert failed["status"] == "access_denied" and failed["data"] is None
    assert MARKER not in json.dumps(
        [
            east,
            _archive(root, "s3", "GetBucketAcl"),
            _archive(root, "s3", "GetBucketWebsite"),
            _archive(root, "s3control", "GetAccessPoint"),
            _archive(root, "s3control", "ListAccessPoints", WEST),
        ]
    )
