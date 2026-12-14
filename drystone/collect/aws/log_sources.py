"""Log source configuration per family: enabled flags and destination classes only.

Each family reads configuration that already names the destination, then keeps a
closed projection: a destination is saved as its service class and whether its account
is the audited one. Destination names and ARNs, tags, formats and endpoints are never
saved, and no call reads log contents. A failed or malformed read makes the whole key an
error for that region (or the global key): partial rows are never stored as collected.
"""

import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any

from drystone.collect.aws.s3 import _regional_clients
from drystone.collect.aws.topic_subscriptions import _failure_entry
from drystone.collect.base import (
    GLOBAL_REGION,
    CollectionContext,
    Collector,
    _build_entry,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry

FLOW_LOGS = "ec2/flow_logs"
ELBV2_LOGGING = "elbv2/load_balancer_logging"
ELB_LOGGING = "elb/load_balancer_logging"
CLOUDFRONT_LOGGING = "cloudfront/distribution_logging"
WAF_LOGGING = "wafv2/regional_logging"
CLOUDFRONT_WAF_LOGGING = "wafv2/cloudfront_logging"
API_STAGE_LOGGING = "apigateway/stage_logging"
BUCKET_LOGGING = "s3/bucket_logging"
FUNCTION_LOGGING = "lambda/function_logging"

_FLOW_DESTINATIONS = ("cloud-watch-logs", "s3", "kinesis-data-firehose")
_TRAFFIC = ("ACCEPT", "REJECT", "ALL")
_RESOURCE_KINDS = ("vpc", "subnet", "eni")
_SERVICES = ("logs", "s3", "firehose")
_LB_TYPES = ("application", "network", "gateway")
_LOG_FORMATS = ("Text", "JSON")


class MalformedLogSourceResponse(Exception):
    """A listing repeats an identity, or a row is not a mapping."""


def _rows(pages: Iterable[Mapping[str, Any]], member: str, identity: str) -> list[Any]:
    """Rows of every page; a repeated or unidentified row makes the read malformed."""
    rows: list[Any] = []
    seen: set[str] = set()
    for page in pages:
        for row in page.get(member) or []:
            if not isinstance(row, Mapping):
                raise MalformedLogSourceResponse("row is not a mapping")
            value = row.get(identity)
            if not isinstance(value, str) or not value or value in seen:
                raise MalformedLogSourceResponse("row without a unique identity")
            seen.add(value)
            rows.append(row)
    return rows


def _next_pages(
    call: Callable[..., Mapping[str, Any]], token: str, **params: Any
) -> Iterator[Mapping[str, Any]]:
    """Pages of a call whose next token is sent back under the same name."""
    seen: set[str] = set()
    while True:
        page = call(**params)
        yield page
        value = page.get(token)
        if not value:
            return
        if not isinstance(value, str) or value in seen:
            raise MalformedLogSourceResponse("repeated page token")
        seen.add(value)
        params = {**params, token: value}


def _destination(arn: Any, account_id: str) -> dict[str, Any] | None:
    """Service class and in-account flag; the ARN and any name in it are never kept."""
    if not isinstance(arn, str):
        return None
    parts = arn.split(":")
    if len(parts) < 5 or parts[0] != "arn":
        return None
    row: dict[str, Any] = {"Service": parts[2] if parts[2] in _SERVICES else "other"}
    # ARNs without an account (S3 buckets) cannot be placed, so they carry no flag.
    if len(parts) >= 6 and parts[4]:
        row["InAccount"] = parts[4] == account_id
    return row


def _destinations(arns: Any, account_id: str) -> list[dict[str, Any]]:
    found = [row for arn in arns or [] if (row := _destination(arn, account_id)) is not None]
    return sorted(found, key=lambda row: (row["Service"], str(row.get("InAccount", ""))))


def _flag(values: Mapping[str, Any], key: str) -> bool | None:
    value = values.get(key)
    return value == "true" if value in ("true", "false") else None


_OWN_LOG_GROUP = re.compile(r"[A-Za-z0-9._/#-]{1,512}")


def _own_log_group(arn: Any, account_id: str) -> str | None:
    """Log group name, only when the destination ARN carries the audited account id."""
    if not isinstance(arn, str):
        return None
    parts = arn.split(":")
    if len(parts) < 7 or parts[0] != "arn" or parts[2] != "logs" or parts[4] != account_id:
        return None
    if parts[5] != "log-group" or _OWN_LOG_GROUP.fullmatch(parts[6]) is None:
        return None
    return parts[6]


def _flow_log(row: Mapping[str, Any], account_id: str) -> dict[str, Any]:
    out: dict[str, Any] = {"FlowLogId": row["FlowLogId"]}
    resource = row.get("ResourceId")
    if isinstance(resource, str) and resource.split("-", 1)[0] in _RESOURCE_KINDS:
        out["ResourceKind"] = resource.split("-", 1)[0]
    if isinstance(kind := row.get("LogDestinationType"), str) and kind in _FLOW_DESTINATIONS:
        out["DestinationType"] = kind
    if isinstance(traffic := row.get("TrafficType"), str) and traffic in _TRAFFIC:
        out["TrafficType"] = traffic
    if isinstance(status := row.get("FlowLogStatus"), str):
        out["Active"] = status == "ACTIVE"
    if isinstance(deliver := row.get("DeliverLogsStatus"), str):
        out["DeliveryOk"] = deliver == "SUCCESS"
    if type(interval := row.get("MaxAggregationInterval")) is int:
        out["MaxAggregationInterval"] = interval
    if (found := _destination(row.get("LogDestination"), account_id)) is not None:
        out["Destination"] = found
    if (group := _own_log_group(row.get("LogDestination"), account_id)) is not None:
        out["LogGroupName"] = group
    return out


def _distribution_ids(client: Any) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()
    params: dict[str, Any] = {}
    while True:
        listing = client.list_distributions(**params).get("DistributionList") or {}
        for row in _rows([{"Items": listing.get("Items") or []}], "Items", "Id"):
            ids.append(row["Id"])
        marker = listing.get("NextMarker") if listing.get("IsTruncated") is True else None
        if not marker:
            return ids
        if not isinstance(marker, str) or marker in seen:
            raise MalformedLogSourceResponse("repeated distribution marker")
        seen.add(marker)
        params = {"Marker": marker}


def _waf_rows(ctx: CollectionContext, client: Any, scope: str) -> list[dict[str, Any]]:
    configs = _rows(
        _next_pages(
            lambda **params: client.list_logging_configurations(**params),
            "NextMarker",
            Scope=scope,
        ),
        "LoggingConfigurations",
        "ResourceArn",
    )
    return [
        {
            "ResourceArn": config["ResourceArn"],
            "Destinations": _destinations(config.get("LogDestinationConfigs"), ctx.account_id),
        }
        for config in configs
    ]


def _stages(
    stages: Any, name_key: str, settings_key: str, destination_key: str, account_id: str
) -> list[dict[str, Any]]:
    rows = []
    for stage in _rows([{"Stages": stages or []}], "Stages", name_key):
        row: dict[str, Any] = {"StageName": stage[name_key]}
        settings = stage.get(settings_key)
        if settings is None:
            row["AccessLogEnabled"] = False
        elif isinstance(settings, Mapping):
            destination = settings.get(destination_key)
            row["AccessLogEnabled"] = isinstance(destination, str) and destination != ""
            if (found := _destination(destination, account_id)) is not None:
                row["Destination"] = found
        rows.append(row)
    return rows


class _Family(Collector):
    """One key per family: a read per region (or once, global), failures declared."""

    key_name = ""
    scope = "regional"

    def read(self, ctx: CollectionContext, region: str) -> list[Any]:
        raise NotImplementedError

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        regions = (GLOBAL_REGION,) if self.scope == "global" else ctx.regions
        api_calls = self.produces[self.key_name]
        for region in regions:
            try:
                rows = self.read(ctx, region)
            except Exception as exc:  # noqa: BLE001 - region is declared, never partial
                yield _failure_entry(
                    ctx,
                    key=self.key_name,
                    region=region,
                    api_calls=api_calls,
                    exc=exc,
                    service_disabled=(),
                )
                continue
            yield _build_entry(
                ctx,
                key=self.key_name,
                region=region,
                status=CollectionStatus.collected,
                data=rows,
                api_calls=api_calls,
            )


class FlowLogsCollector(_Family):
    service = "flow_logs"
    key_name = FLOW_LOGS
    produces = {FLOW_LOGS: ("ec2:DescribeFlowLogs",)}

    def read(self, ctx, region):
        client = ctx.client("ec2", region)
        pages = client.get_paginator("describe_flow_logs").paginate()
        return [_flow_log(row, ctx.account_id) for row in _rows(pages, "FlowLogs", "FlowLogId")]


class LoadBalancerLoggingCollector(_Family):
    service = "elbv2_logging"
    key_name = ELBV2_LOGGING
    produces = {
        ELBV2_LOGGING: (
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeLoadBalancerAttributes",
        )
    }

    def read(self, ctx, region):
        client = ctx.client("elbv2", region)
        rows = []
        pages = client.get_paginator("describe_load_balancers").paginate()
        for lb in _rows(pages, "LoadBalancers", "LoadBalancerArn"):
            arn = lb["LoadBalancerArn"]
            attributes = client.describe_load_balancer_attributes(LoadBalancerArn=arn)
            values = {
                item["Key"]: item.get("Value")
                for item in attributes.get("Attributes") or []
                if isinstance(item, Mapping) and isinstance(item.get("Key"), str)
            }
            row: dict[str, Any] = {"LoadBalancerArn": arn}
            if lb.get("Type") in _LB_TYPES:
                row["Type"] = lb["Type"]
            for field, key in (
                ("AccessLogsEnabled", "access_logs.s3.enabled"),
                ("ConnectionLogsEnabled", "connection_logs.s3.enabled"),
            ):
                if (flag := _flag(values, key)) is not None:
                    row[field] = flag
            rows.append(row)
        return rows


class ClassicLoadBalancerLoggingCollector(_Family):
    service = "elb_logging"
    key_name = ELB_LOGGING
    produces = {
        ELB_LOGGING: (
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeLoadBalancerAttributes",
        )
    }

    def read(self, ctx, region):
        client = ctx.client("elb", region)
        rows = []
        pages = client.get_paginator("describe_load_balancers").paginate()
        for lb in _rows(pages, "LoadBalancerDescriptions", "LoadBalancerName"):
            name = lb["LoadBalancerName"]
            attributes = client.describe_load_balancer_attributes(LoadBalancerName=name)
            access = (attributes.get("LoadBalancerAttributes") or {}).get("AccessLog")
            row: dict[str, Any] = {"LoadBalancerName": name}
            if isinstance(access, Mapping) and type(enabled := access.get("Enabled")) is bool:
                row["AccessLogEnabled"] = enabled
            rows.append(row)
        return rows


class CloudFrontLoggingCollector(_Family):
    service = "cloudfront_logging"
    scope = "global"
    key_name = CLOUDFRONT_LOGGING
    produces = {
        CLOUDFRONT_LOGGING: ("cloudfront:ListDistributions", "cloudfront:GetDistributionConfig")
    }

    def read(self, ctx, region):
        client = ctx.client("cloudfront", GLOBAL_REGION)
        rows = []
        for distribution_id in _distribution_ids(client):
            config = client.get_distribution_config(Id=distribution_id).get("DistributionConfig")
            logging = (config or {}).get("Logging")
            row: dict[str, Any] = {"Id": distribution_id}
            if isinstance(logging, Mapping) and type(enabled := logging.get("Enabled")) is bool:
                row["LoggingEnabled"] = enabled
            rows.append(row)
        return rows


class WafLoggingCollector(_Family):
    service = "waf_logging"
    key_name = WAF_LOGGING
    produces = {WAF_LOGGING: ("wafv2:ListLoggingConfigurations",)}

    def read(self, ctx, region):
        return _waf_rows(ctx, ctx.client("wafv2", region), "REGIONAL")


class CloudFrontWafLoggingCollector(_Family):
    service = "cloudfront_waf_logging"
    scope = "global"
    key_name = CLOUDFRONT_WAF_LOGGING
    produces = {CLOUDFRONT_WAF_LOGGING: ("wafv2:ListLoggingConfigurations",)}

    def read(self, ctx, region):
        return _waf_rows(ctx, ctx.client("wafv2", GLOBAL_REGION), "CLOUDFRONT")


class ApiStageLoggingCollector(_Family):
    service = "api_stage_logging"
    key_name = API_STAGE_LOGGING
    produces = {API_STAGE_LOGGING: ("apigateway:GET",)}

    def read(self, ctx, region):
        rest = ctx.client("apigateway", region)
        rows: list[dict[str, Any]] = []
        for api in _rows(rest.get_paginator("get_rest_apis").paginate(), "items", "id"):
            stages = rest.get_stages(restApiId=api["id"]).get("item")
            rows.append(
                {
                    "ApiKind": "rest",
                    "ApiId": api["id"],
                    "Stages": _stages(
                        stages, "stageName", "accessLogSettings", "destinationArn", ctx.account_id
                    ),
                }
            )
        http = ctx.client("apigatewayv2", region)
        pages = _next_pages(lambda **params: http.get_apis(**params), "NextToken")
        for api in _rows(pages, "Items", "ApiId"):
            stages = http.get_stages(ApiId=api["ApiId"]).get("Items")
            rows.append(
                {
                    "ApiKind": "websocket" if api.get("ProtocolType") == "WEBSOCKET" else "http",
                    "ApiId": api["ApiId"],
                    "Stages": _stages(
                        stages, "StageName", "AccessLogSettings", "DestinationArn", ctx.account_id
                    ),
                }
            )
        return rows


class BucketLoggingCollector(_Family):
    service = "bucket_logging"
    scope = "global"
    key_name = BUCKET_LOGGING
    produces = {
        BUCKET_LOGGING: ("s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketLogging")
    }

    def read(self, ctx, region):
        clients = _regional_clients(ctx)
        hint = ctx.regions[0] if ctx.regions else GLOBAL_REGION
        pages = (
            clients(hint)
            .get_paginator("list_buckets")
            .paginate(PaginationConfig={"PageSize": 1000})
        )
        names = [row["Name"] for row in _rows(pages, "Buckets", "Name")]
        owned = set(names)
        rows = []
        for name in sorted(names):
            params = {"Bucket": name, "ExpectedBucketOwner": ctx.account_id}
            location = clients(hint).get_bucket_location(**params).get("LocationConstraint")
            bucket_region = location if isinstance(location, str) and location else "us-east-1"
            row: dict[str, Any] = {"Bucket": name}
            if bucket_region in ctx.regions:
                logging = clients(bucket_region).get_bucket_logging(**params).get("LoggingEnabled")
                row["LoggingEnabled"] = isinstance(logging, Mapping)
                if isinstance(logging, Mapping) and isinstance(
                    target := logging.get("TargetBucket"), str
                ):
                    row["TargetInAccount"] = target in owned
            rows.append(row)
        return rows


class FunctionLoggingCollector(_Family):
    service = "function_logging"
    key_name = FUNCTION_LOGGING
    produces = {FUNCTION_LOGGING: ("lambda:ListFunctions",)}

    def read(self, ctx, region):
        client = ctx.client("lambda", region)
        pages = client.get_paginator("list_functions").paginate()
        rows = []
        for function in _rows(pages, "Functions", "FunctionName"):
            name = function["FunctionName"]
            row: dict[str, Any] = {"FunctionName": name}
            logging = function.get("LoggingConfig")
            if isinstance(logging, Mapping):
                if logging.get("LogFormat") in _LOG_FORMATS:
                    row["LogFormat"] = logging["LogFormat"]
                if isinstance(group := logging.get("LogGroup"), str):
                    row["DefaultLogGroup"] = group == f"/aws/lambda/{name}"
            rows.append(row)
        return rows
