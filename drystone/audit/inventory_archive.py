"""Closed raw-archive projections for regional and global inventory reads.

Each projection keeps only the identifying fields that `collect/aws/inventory.py` keeps from each
item (`REGIONAL_TYPES` and `GLOBAL_TYPES`), in the same item order. Items the evidence excludes,
such as CloudFormation stacks in DELETE_COMPLETE, are excluded as well. Tags, descriptions, owner
details, endpoints, pagination tokens and response metadata are never archived. Errors keep only
the classified error code.
"""

from collections.abc import Mapping
from typing import Any

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.network_path_archive import MalformedNetworkListing

REGIONAL = "inventory"
GLOBAL = "inventory_global"

# (collector label, service, operation) -> (response member, identifying fields kept per item).
_LISTS = {
    (REGIONAL, "apigateway", "GetRestApis"): ("items", ("id",)),
    (REGIONAL, "apigatewayv2", "GetApis"): ("Items", ("ApiId",)),
    (REGIONAL, "cloudformation", "ListStacks"): (
        "StackSummaries",
        ("StackName", "StackId", "StackStatus"),
    ),
    (REGIONAL, "efs", "DescribeFileSystems"): ("FileSystems", ("FileSystemId",)),
    (REGIONAL, "elb", "DescribeLoadBalancers"): (
        "LoadBalancerDescriptions",
        ("LoadBalancerName",),
    ),
    (REGIONAL, "elbv2", "DescribeLoadBalancers"): ("LoadBalancers", ("LoadBalancerArn",)),
    (REGIONAL, "rds", "DescribeDBClusters"): ("DBClusters", ("DBClusterIdentifier",)),
    (REGIONAL, "rds", "DescribeDBInstances"): ("DBInstances", ("DBInstanceIdentifier",)),
    (GLOBAL, "route53", "ListHostedZones"): ("HostedZones", ("Id",)),
    (GLOBAL, "s3", "ListBuckets"): ("Buckets", ("Name",)),
}
# CloudFront nests its items under DistributionList in each page.
_CLOUDFRONT = (GLOBAL, "cloudfront", "ListDistributions")
_CLOUDFRONT_FIELDS = ("Id",)
# The evidence drops deleted stacks before it counts and projects them.
_EXCLUDED_ITEMS = {
    (REGIONAL, "cloudformation", "ListStacks"): lambda row: (
        row.get("StackStatus") == "DELETE_COMPLETE"
    ),
}

OPERATIONS = frozenset([*_LISTS, _CLOUDFRONT])


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise MalformedNetworkListing
    return value


def _rows(payload: Mapping[str, Any], member: str, fields: tuple[str, ...], key) -> list:
    items = payload.get(member) or []
    if not isinstance(items, list):
        raise MalformedNetworkListing
    excluded = _EXCLUDED_ITEMS.get(key)
    kept = []
    for item in items:
        row = _mapping(item)
        if excluded is not None and excluded(row):
            continue
        # Same rule as the evidence: a field is kept when present, even if it is null.
        kept.append({field: row[field] for field in fields if field in row})
    return kept


def _project(key, response):
    if key == _CLOUDFRONT:
        distribution = _mapping(_mapping(response).get("DistributionList"))
        rows = _rows(distribution, "Items", _CLOUDFRONT_FIELDS, key)
        return {"DistributionList": {"Items": rows}}
    member, fields = _LISTS[key]
    return {member: _rows(_mapping(response), member, fields, key)}


def project_archive(collector, service, operation, *, params, response, error, http_status):
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return {}, None, {"code": aws_error_code(code)}, "error"
    try:
        kept = _project((collector, service, operation), response)
    except MalformedNetworkListing:
        return {}, None, None, "partial"
    return {}, kept, None, "success"
