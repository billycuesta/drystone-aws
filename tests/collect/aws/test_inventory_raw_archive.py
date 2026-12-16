"""Inventory raw archive: closed projections reach disk, dropped members never do.

Reads are served through botocore's before-call hook and collected by the production inventory
collectors inside take_snapshot. Expected kept members follow the evidence built in
collect/aws/inventory.py: each item keeps only the identifying fields of its resource type.
"""

import collections
import copy
import gzip
import json

import boto3
import pytest
from botocore.awsrequest import AWSResponse

from drystone.audit import inventory_archive as archive
from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws.inventory import GlobalInventoryCollector, RegionalInventoryCollector
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.conftest import FIXED_TIME

REGION = "us-east-1"
ACCOUNT = "123456789012"
REGIONAL = "inventory"
GLOBAL = "inventory_global"

# Markers that must never reach a route archive. Every route sees the response metadata
# and pagination token markers, and each route sees its own dropped member markers.
REQUEST_ID = "dropped-response-metadata-request-id-marker"
TOKEN = "dropped-pagination-token-marker"
DENIAL_MARKER = "dropped-denial-message-marker"
TAG = "dropped-inventory-tag-marker"
DESCRIPTION = "dropped-inventory-description-marker"
ENDPOINT = "dropped-inventory-endpoint-marker"
USER = "dropped-inventory-master-username-marker"
OWNER = "dropped-inventory-owner-display-name-marker"
DELETED_STACK = "dropped-inventory-deleted-stack-marker"
DISTRIBUTION_DOMAIN = "dropped-inventory-distribution-domain-marker"
ZONE_COMMENT = "dropped-inventory-zone-comment-marker"


def _meta(**extra):
    return {"ResponseMetadata": {"HTTPStatusCode": 200, "RequestId": REQUEST_ID}, **extra}


# Per route: service, the collector that runs it, scripted pages (one per paginated call),
# the kept page bodies, and the markers that must never reach the archive.
ROUTES = {
    (REGIONAL, "apigateway", "GetRestApis"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                items=[
                    {
                        "id": "api1",
                        "name": "api-1",
                        "description": DESCRIPTION,
                        "position": TOKEN,
                        "tags": {"owner": TAG},
                    }
                ],
                position=TOKEN,
            ),
            _meta(items=[{"id": "api2", "name": "api-2", "tags": {"owner": TAG}}]),
        ],
        "kept": [{"items": [{"id": "api1"}]}, {"items": [{"id": "api2"}]}],
        "dropped": (DESCRIPTION, TAG),
    },
    (REGIONAL, "apigatewayv2", "GetApis"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                Items=[
                    {
                        "ApiId": "a1",
                        "Name": "http-1",
                        "Description": DESCRIPTION,
                        "Tags": {"owner": TAG},
                    }
                ],
                NextToken=TOKEN,
            ),
            _meta(Items=[{"ApiId": "a2", "Name": "http-2", "Tags": {"owner": TAG}}]),
        ],
        "kept": [{"Items": [{"ApiId": "a1"}]}, {"Items": [{"ApiId": "a2"}]}],
        "dropped": (DESCRIPTION, TAG),
    },
    (REGIONAL, "cloudformation", "ListStacks"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                StackSummaries=[
                    {
                        "StackName": "stack-a",
                        "StackId": "arn:synthetic:stack-a",
                        "StackStatus": "CREATE_COMPLETE",
                        "TemplateDescription": DESCRIPTION,
                    },
                    {
                        "StackName": DELETED_STACK,
                        "StackId": "arn:synthetic:stack-gone",
                        "StackStatus": "DELETE_COMPLETE",
                    },
                ],
                NextToken=TOKEN,
            ),
            _meta(
                StackSummaries=[
                    {
                        "StackName": "stack-b",
                        "StackId": "arn:synthetic:stack-b",
                        "StackStatus": "UPDATE_COMPLETE",
                    }
                ]
            ),
        ],
        "kept": [
            {
                "StackSummaries": [
                    {
                        "StackName": "stack-a",
                        "StackId": "arn:synthetic:stack-a",
                        "StackStatus": "CREATE_COMPLETE",
                    }
                ]
            },
            {
                "StackSummaries": [
                    {
                        "StackName": "stack-b",
                        "StackId": "arn:synthetic:stack-b",
                        "StackStatus": "UPDATE_COMPLETE",
                    }
                ]
            },
        ],
        "dropped": (DESCRIPTION, DELETED_STACK),
    },
    (REGIONAL, "efs", "DescribeFileSystems"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                FileSystems=[
                    {
                        "FileSystemId": "fs-1",
                        "Name": "share-1",
                        "CreationToken": DESCRIPTION,
                        "Tags": [{"Key": "owner", "Value": TAG}],
                    }
                ],
                NextMarker=TOKEN,
            ),
            _meta(FileSystems=[{"FileSystemId": "fs-2", "Name": "share-2"}]),
        ],
        "kept": [
            {"FileSystems": [{"FileSystemId": "fs-1"}]},
            {"FileSystems": [{"FileSystemId": "fs-2"}]},
        ],
        "dropped": (DESCRIPTION, TAG),
    },
    (REGIONAL, "elb", "DescribeLoadBalancers"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                LoadBalancerDescriptions=[
                    {"LoadBalancerName": "classic-1", "DNSName": ENDPOINT, "Scheme": "internal"}
                ],
                NextMarker=TOKEN,
            ),
            _meta(
                LoadBalancerDescriptions=[{"LoadBalancerName": "classic-2", "DNSName": ENDPOINT}]
            ),
        ],
        "kept": [
            {"LoadBalancerDescriptions": [{"LoadBalancerName": "classic-1"}]},
            {"LoadBalancerDescriptions": [{"LoadBalancerName": "classic-2"}]},
        ],
        "dropped": (ENDPOINT,),
    },
    (REGIONAL, "elbv2", "DescribeLoadBalancers"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                LoadBalancers=[
                    {
                        "LoadBalancerArn": "arn:synthetic:lb-1",
                        "DNSName": ENDPOINT,
                        "Scheme": "internal",
                        "AvailabilityZones": [{"SubnetId": DESCRIPTION}],
                    }
                ],
                NextMarker=TOKEN,
            ),
            _meta(LoadBalancers=[{"LoadBalancerArn": "arn:synthetic:lb-2", "DNSName": ENDPOINT}]),
        ],
        "kept": [
            {"LoadBalancers": [{"LoadBalancerArn": "arn:synthetic:lb-1"}]},
            {"LoadBalancers": [{"LoadBalancerArn": "arn:synthetic:lb-2"}]},
        ],
        "dropped": (ENDPOINT, DESCRIPTION),
    },
    (REGIONAL, "rds", "DescribeDBClusters"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                DBClusters=[
                    {
                        "DBClusterIdentifier": "cluster-1",
                        "MasterUsername": USER,
                        "Endpoint": ENDPOINT,
                        "TagList": [{"Key": "owner", "Value": TAG}],
                    }
                ],
                Marker=TOKEN,
            ),
            _meta(DBClusters=[{"DBClusterIdentifier": "cluster-2", "MasterUsername": USER}]),
        ],
        "kept": [
            {"DBClusters": [{"DBClusterIdentifier": "cluster-1"}]},
            {"DBClusters": [{"DBClusterIdentifier": "cluster-2"}]},
        ],
        "dropped": (USER, ENDPOINT, TAG),
    },
    (REGIONAL, "rds", "DescribeDBInstances"): {
        "collector": RegionalInventoryCollector,
        "pages": [
            _meta(
                DBInstances=[
                    {
                        "DBInstanceIdentifier": "db-1",
                        "MasterUsername": USER,
                        "Endpoint": ENDPOINT,
                        "TagList": [{"Key": "owner", "Value": TAG}],
                    }
                ],
                Marker=TOKEN,
            ),
            _meta(DBInstances=[{"DBInstanceIdentifier": "db-2", "MasterUsername": USER}]),
        ],
        "kept": [
            {"DBInstances": [{"DBInstanceIdentifier": "db-1"}]},
            {"DBInstances": [{"DBInstanceIdentifier": "db-2"}]},
        ],
        "dropped": (USER, ENDPOINT, TAG),
    },
    (GLOBAL, "cloudfront", "ListDistributions"): {
        "collector": GlobalInventoryCollector,
        "pages": [
            _meta(
                DistributionList={
                    "Items": [
                        {"Id": "E1", "DomainName": DISTRIBUTION_DOMAIN, "Comment": DESCRIPTION}
                    ],
                    "IsTruncated": True,
                    "NextMarker": TOKEN,
                }
            ),
            _meta(DistributionList={"Items": [{"Id": "E2", "DomainName": DISTRIBUTION_DOMAIN}]}),
        ],
        "kept": [
            {"DistributionList": {"Items": [{"Id": "E1"}]}},
            {"DistributionList": {"Items": [{"Id": "E2"}]}},
        ],
        "dropped": (DISTRIBUTION_DOMAIN, DESCRIPTION),
    },
    (GLOBAL, "route53", "ListHostedZones"): {
        "collector": GlobalInventoryCollector,
        "pages": [
            _meta(
                HostedZones=[
                    {
                        "Id": "/hostedzone/Z1",
                        "Name": "zone-1.example.test",
                        "Config": {"PrivateZone": True, "Comment": ZONE_COMMENT},
                    }
                ],
                IsTruncated=True,
                NextMarker=TOKEN,
                MaxItems="100",
            ),
            _meta(
                HostedZones=[
                    {
                        "Id": "/hostedzone/Z2",
                        "Name": "zone-2.example.test",
                        "Config": {"Comment": ZONE_COMMENT},
                    }
                ],
                IsTruncated=False,
            ),
        ],
        "kept": [
            {"HostedZones": [{"Id": "/hostedzone/Z1"}]},
            {"HostedZones": [{"Id": "/hostedzone/Z2"}]},
        ],
        "dropped": (ZONE_COMMENT,),
    },
    (GLOBAL, "s3", "ListBuckets"): {
        "collector": GlobalInventoryCollector,
        "pages": [
            _meta(
                Buckets=[{"Name": "bucket-a", "CreationDate": "2026-01-01T00:00:00Z"}],
                Owner={"DisplayName": OWNER, "ID": OWNER},
                ContinuationToken=TOKEN,
            ),
            _meta(
                Buckets=[{"Name": "bucket-b", "CreationDate": "2026-01-02T00:00:00Z"}],
                Owner={"DisplayName": OWNER, "ID": OWNER},
            ),
        ],
        "kept": [{"Buckets": [{"Name": "bucket-a"}]}, {"Buckets": [{"Name": "bucket-b"}]}],
        "dropped": (OWNER,),
    },
}


class HookedSession:
    def __init__(self, session, reply):
        self._session = session
        self._reply = reply

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        client = self._session.client(
            service_name, region_name=region_name, config=config, **kwargs
        )
        client.meta.events.register("before-call.*.*", self._reply)
        return client


def _script(denied=frozenset()):
    """Reply with the scripted pages for each route in order, and AccessDenied for the rest."""
    counts = collections.Counter()
    scripts = {(service, op): route["pages"] for (_, service, op), route in ROUTES.items()}

    def reply(model, **_):
        route = (model.service_model.service_name, model.name)
        if route in denied or route not in scripts:
            denial = {
                "Error": {"Code": "AccessDenied", "Message": DENIAL_MARKER},
                "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": REQUEST_ID},
            }
            return AWSResponse(None, 400, {}, None), denial
        pages = scripts[route]
        page = pages[min(counts[route], len(pages) - 1)]
        counts[route] += 1
        return AWSResponse(None, 200, {}, None), copy.deepcopy(page)

    return reply


def _records(root):
    found = {}
    for path in sorted((root / "raw").rglob("*.json.gz")):
        raw = gzip.decompress(path.read_bytes()).decode()
        record = json.loads(raw)
        key = (record["collector"], record["service"], record["operation"])
        found.setdefault(key, []).append((record, raw))
    return found


def _snapshot(tmp_path, session, collectors, reply):
    ctx = CollectionContext(
        session=HookedSession(session, reply),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    return root


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory):
    session = boto3.Session(
        region_name=REGION, aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    root = _snapshot(
        tmp_path_factory.mktemp("inventory_archive"),
        session,
        [RegionalInventoryCollector(), GlobalInventoryCollector()],
        _script(),
    )
    return root


def test_every_declared_route_is_read_and_recorded(snapshot):
    assert set(ROUTES) <= set(_records(snapshot))


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_kept_members_are_exactly_the_evidence_members(snapshot, route):
    records = _records(snapshot)[route]
    assert [record["response"] for record, _ in records] == ROUTES[route]["kept"]
    for record, _ in records:
        assert record["status"] == "success"
        assert record["error"] is None
        assert record["params"] == {}
        assert record["response_metadata"] == {}


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_dropped_members_never_reach_the_route_archive(snapshot, route):
    raw_text = "\n".join(raw for _, raw in _records(snapshot)[route])
    for marker in (REQUEST_ID, TOKEN, *ROUTES[route]["dropped"]):
        assert marker not in raw_text, marker


def test_cloudformation_deleted_stacks_are_excluded_like_the_evidence(snapshot):
    raw_text = "\n".join(
        raw for _, raw in _records(snapshot)[(REGIONAL, "cloudformation", "ListStacks")]
    )
    assert DELETED_STACK not in raw_text


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_access_denied_is_archived_as_a_code_only(tmp_path, session, route):
    collector = ROUTES[route]["collector"]
    _, service, operation = route
    root = _snapshot(tmp_path, session, [collector()], _script(denied={(service, operation)}))
    ((record, raw),) = _records(root)[route]
    assert record["status"] == "error"
    assert record["response"] is None
    assert record["error"] == {"code": aws_error_code("AccessDenied")}
    assert DENIAL_MARKER not in raw


@pytest.mark.parametrize(
    ("body", "status", "kept"),
    [
        ({"items": "x"}, "partial", None),
        ({"items": [None]}, "partial", None),
        ({}, "success", {"items": []}),
    ],
)
def test_malformed_and_empty_replies_follow_the_partial_contract(body, status, kept):
    route = (REGIONAL, "apigateway", "GetRestApis")
    params, out, error, outcome = archive.project_archive(
        *route, params={}, response=body, error=None, http_status=200
    )
    assert (outcome, out, error, params) == (status, kept, None, {})


def test_inline_error_is_archived_as_a_code_only():
    body = {"Error": {"Code": "AccessDenied", "Message": DENIAL_MARKER}}
    params, out, error, outcome = archive.project_archive(
        REGIONAL, "apigateway", "GetRestApis", params={}, response=body, error=None, http_status=200
    )
    assert (outcome, out, params) == ("error", None, {})
    assert error == {"code": aws_error_code("AccessDenied")}


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_non_mapping_page_is_partial_for_every_route(route):
    for body in ("not a mapping", ["not", "a", "mapping"]):
        params, out, error, outcome = archive.project_archive(
            *route, params={}, response=body, error=None, http_status=200
        )
        assert (outcome, out, error, params) == ("partial", None, None, {})
