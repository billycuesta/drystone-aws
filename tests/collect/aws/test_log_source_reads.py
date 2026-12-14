"""Log source reads (phase 9, block B): flow logs, load balancers, distributions,
WAF, API stages, bucket access logging and function log groups.

Real botocore clients with botocore Stubber responses (no network). Saved rows keep
closed fields only: enabled flags, destination classes and in-account flags. Destination
names and ARNs, foreign log groups, bucket names, tags and endpoints must never be saved.
"""

import json
from collections.abc import Mapping
from datetime import UTC, datetime

import boto3
import pytest
from botocore.stub import Stubber

from drystone.collect.aws.log_sources import (
    ApiStageLoggingCollector,
    BucketLoggingCollector,
    ClassicLoadBalancerLoggingCollector,
    CloudFrontLoggingCollector,
    CloudFrontWafLoggingCollector,
    FlowLogsCollector,
    FunctionLoggingCollector,
    LoadBalancerLoggingCollector,
    WafLoggingCollector,
)
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

ACCOUNT = "123456789012"
FOREIGN = "210987654321"
REGION = "us-east-1"
NOW = datetime(2026, 12, 1, tzinfo=UTC)
MAIL = "alice@example.com"
IP = "203.0.113.7"
FOREIGN_BUCKET = "foreign-flow-bucket"
FOREIGN_GROUP = "/example/foreign-group"
FOREIGN_STREAM = "foreign-stream"
FOREIGN_GROUP_ARN = f"arn:aws:logs:{REGION}:{FOREIGN}:log-group:{FOREIGN_GROUP}"
LB = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/web/abc"


class FixedSession:
    def __init__(self, clients):
        self._clients = clients

    def client(self, *, service_name, region_name, **kwargs):
        return self._clients[service_name]


def stubbed(service):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client(service, region_name=REGION)
    return client, Stubber(client)


def context(clients):
    return CollectionContext(
        session=FixedSession(clients),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: NOW,
    )


def plain(value):
    """EvidenceEntry freezes data into mappings and tuples; compare as plain values."""
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return value


def one(collector, ctx):
    (entry,) = list(collector.collect(ctx))
    return entry


def assert_private(data, *forbidden):
    text = json.dumps(plain(data))
    for value in (MAIL, IP, FOREIGN, FOREIGN_BUCKET, FOREIGN_GROUP, FOREIGN_STREAM, *forbidden):
        assert value not in text, value


def flow_log(flow_id, resource, kind, destination, *, status="ACTIVE", deliver="SUCCESS"):
    return {
        "FlowLogId": flow_id,
        "ResourceId": resource,
        "TrafficType": "ALL",
        "LogDestinationType": kind,
        "LogDestination": destination,
        "FlowLogStatus": status,
        "DeliverLogsStatus": deliver,
        "MaxAggregationInterval": 600,
        "Tags": [{"Key": "owner", "Value": MAIL}],
    }


def test_flow_logs_keep_closed_fields_and_follow_pages():
    ec2, stub = stubbed("ec2")
    stub.add_response(
        "describe_flow_logs",
        {
            "FlowLogs": [
                flow_log(
                    "fl-1",
                    "vpc-1",
                    "cloud-watch-logs",
                    f"arn:aws:logs:{REGION}:{FOREIGN}:log-group:{FOREIGN_GROUP}",
                )
            ],
            "NextToken": "page-two",
        },
    )
    stub.add_response(
        "describe_flow_logs",
        {
            "FlowLogs": [
                flow_log(
                    "fl-2",
                    "subnet-2",
                    "s3",
                    f"arn:aws:s3:::{FOREIGN_BUCKET}/flow",
                    status="FAILED",
                )
            ]
        },
    )
    with stub:
        entry = one(FlowLogsCollector(), context({"ec2": ec2}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {
            "FlowLogId": "fl-1",
            "ResourceKind": "vpc",
            "DestinationType": "cloud-watch-logs",
            "TrafficType": "ALL",
            "Active": True,
            "DeliveryOk": True,
            "MaxAggregationInterval": 600,
            "Destination": {"Service": "logs", "InAccount": False},
        },
        {
            "FlowLogId": "fl-2",
            "ResourceKind": "subnet",
            "DestinationType": "s3",
            "TrafficType": "ALL",
            "Active": False,
            "DeliveryOk": True,
            "MaxAggregationInterval": 600,
            "Destination": {"Service": "s3"},
        },
    ]
    assert_private(entry.data)


def test_duplicate_flow_log_makes_the_region_an_error():
    ec2, stub = stubbed("ec2")
    row = flow_log("fl-1", "vpc-1", "s3", f"arn:aws:s3:::{FOREIGN_BUCKET}")
    stub.add_response("describe_flow_logs", {"FlowLogs": [row, dict(row)]})
    with stub:
        entry = one(FlowLogsCollector(), context({"ec2": ec2}))
    assert entry.status is not CollectionStatus.collected
    assert entry.data is None


def test_load_balancer_logging_reads_flags_only():
    elbv2, stub = stubbed("elbv2")
    stub.add_response(
        "describe_load_balancers",
        {"LoadBalancers": [{"LoadBalancerArn": LB, "Type": "application"}]},
    )
    stub.add_response(
        "describe_load_balancer_attributes",
        {
            "Attributes": [
                {"Key": "access_logs.s3.enabled", "Value": "true"},
                {"Key": "access_logs.s3.bucket", "Value": FOREIGN_BUCKET},
                {"Key": "connection_logs.s3.enabled", "Value": "false"},
            ]
        },
        {"LoadBalancerArn": LB},
    )
    with stub:
        entry = one(LoadBalancerLoggingCollector(), context({"elbv2": elbv2}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {
            "LoadBalancerArn": LB,
            "Type": "application",
            "AccessLogsEnabled": True,
            "ConnectionLogsEnabled": False,
        }
    ]
    assert_private(entry.data)


def test_classic_load_balancer_logging_reads_the_access_flag_only():
    elb, stub = stubbed("elb")
    stub.add_response(
        "describe_load_balancers", {"LoadBalancerDescriptions": [{"LoadBalancerName": "legacy"}]}
    )
    stub.add_response(
        "describe_load_balancer_attributes",
        {"LoadBalancerAttributes": {"AccessLog": {"Enabled": False}}},
        {"LoadBalancerName": "legacy"},
    )
    with stub:
        entry = one(ClassicLoadBalancerLoggingCollector(), context({"elb": elb}))
    assert plain(entry.data) == [{"LoadBalancerName": "legacy", "AccessLogEnabled": False}]


ORIGIN = {
    "Id": "origin",
    "DomainName": "origin.example.com",
    "CustomOriginConfig": {
        "HTTPPort": 80,
        "HTTPSPort": 443,
        "OriginProtocolPolicy": "https-only",
    },
}


def summary(distribution_id):
    """Every required member of a ListDistributions item, so the stub validates."""
    return {
        "Id": distribution_id,
        "ARN": f"arn:aws:cloudfront::{ACCOUNT}:distribution/{distribution_id}",
        "Status": "Deployed",
        "LastModifiedTime": NOW,
        "DomainName": f"{distribution_id.lower()}.cloudfront.net",
        "Origins": {"Quantity": 1, "Items": [ORIGIN]},
        "DefaultCacheBehavior": {"TargetOriginId": "origin", "ViewerProtocolPolicy": "allow-all"},
        "CacheBehaviors": {"Quantity": 0},
        "CustomErrorResponses": {"Quantity": 0},
        "Comment": "",
        "PriceClass": "PriceClass_All",
        "Enabled": True,
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
        "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
        "WebACLId": "",
        "HttpVersion": "http2",
        "IsIPV6Enabled": True,
        "Aliases": {"Quantity": 0},
        "Staging": False,
    }


def distribution_config(logging):
    config = {
        "CallerReference": "ref",
        "Comment": "",
        "DefaultCacheBehavior": {"TargetOriginId": "origin", "ViewerProtocolPolicy": "allow-all"},
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [ORIGIN]},
    }
    if logging is not None:
        config["Logging"] = logging
    return {"ETag": "E1", "DistributionConfig": config}


def test_cloudfront_logging_is_read_per_distribution_across_pages():
    cloudfront, stub = stubbed("cloudfront")
    stub.add_response(
        "list_distributions",
        {
            "DistributionList": {
                "Marker": "",
                "MaxItems": 100,
                "IsTruncated": True,
                "NextMarker": "page-two",
                "Quantity": 1,
                "Items": [summary("D1")],
            }
        },
    )
    stub.add_response(
        "list_distributions",
        {
            "DistributionList": {
                "Marker": "page-two",
                "MaxItems": 100,
                "IsTruncated": False,
                "Quantity": 1,
                "Items": [summary("D2")],
            }
        },
        {"Marker": "page-two"},
    )
    stub.add_response(
        "get_distribution_config",
        distribution_config({"Enabled": True, "Bucket": FOREIGN_BUCKET, "Prefix": "cf/"}),
        {"Id": "D1"},
    )
    stub.add_response(
        "get_distribution_config", distribution_config({"Enabled": False}), {"Id": "D2"}
    )
    with stub:
        entry = one(CloudFrontLoggingCollector(), context({"cloudfront": cloudfront}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {"Id": "D1", "LoggingEnabled": True},
        {"Id": "D2", "LoggingEnabled": False},
    ]
    assert_private(entry.data)


def waf_config(acl, destinations):
    return {"ResourceArn": acl, "LogDestinationConfigs": destinations}


def test_waf_logging_keeps_destination_classes_and_in_account_flags():
    wafv2, stub = stubbed("wafv2")
    acl_one = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/webacl/one/1"
    acl_two = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/webacl/two/2"
    stub.add_response(
        "list_logging_configurations",
        {
            "LoggingConfigurations": [
                waf_config(
                    acl_one,
                    [
                        f"arn:aws:firehose:{REGION}:{FOREIGN}:deliverystream/{FOREIGN_STREAM}",
                        f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:aws-waf-logs-own",
                    ],
                ),
                waf_config(acl_two, [f"arn:aws:s3:::{FOREIGN_BUCKET}"]),
            ],
            "NextMarker": "m2",
        },
        {"Scope": "REGIONAL"},
    )
    stub.add_response(
        "list_logging_configurations",
        {"LoggingConfigurations": []},
        {"Scope": "REGIONAL", "NextMarker": "m2"},
    )
    with stub:
        entry = one(WafLoggingCollector(), context({"wafv2": wafv2}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {
            "ResourceArn": acl_one,
            "Destinations": [
                {"Service": "firehose", "InAccount": False},
                {"Service": "logs", "InAccount": True},
            ],
        },
        {"ResourceArn": acl_two, "Destinations": [{"Service": "s3"}]},
    ]
    assert_private(entry.data)


def test_cloudfront_scoped_waf_logging_reads_the_global_scope():
    wafv2, stub = stubbed("wafv2")
    acl = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:global/webacl/edge/3"
    stub.add_response(
        "list_logging_configurations",
        {"LoggingConfigurations": [waf_config(acl, [f"arn:aws:s3:::{FOREIGN_BUCKET}"])]},
        {"Scope": "CLOUDFRONT"},
    )
    with stub:
        entry = one(CloudFrontWafLoggingCollector(), context({"wafv2": wafv2}))
    assert plain(entry.data) == [{"ResourceArn": acl, "Destinations": [{"Service": "s3"}]}]
    assert_private(entry.data)


def test_api_stage_logging_covers_rest_and_http_apis():
    apigateway, stub = stubbed("apigateway")
    apigatewayv2, stub_v2 = stubbed("apigatewayv2")
    stub.add_response("get_rest_apis", {"items": [{"id": "rest1"}]})
    stub.add_response(
        "get_stages",
        {
            "item": [
                {
                    "stageName": "prod",
                    "accessLogSettings": {
                        "destinationArn": FOREIGN_GROUP_ARN,
                        "format": f"{MAIL} {IP}",
                    },
                },
                {"stageName": "dev"},
            ]
        },
        {"restApiId": "rest1"},
    )
    stub_v2.add_response(
        "get_apis",
        {
            "Items": [
                {
                    "ApiId": "http1",
                    "Name": "http",
                    "ProtocolType": "HTTP",
                    "RouteSelectionExpression": "$request.method $request.path",
                }
            ]
        },
    )
    stub_v2.add_response(
        "get_stages",
        {
            "Items": [
                {
                    "StageName": "$default",
                    "AccessLogSettings": {
                        "DestinationArn": f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:own"
                    },
                }
            ]
        },
        {"ApiId": "http1"},
    )
    with stub, stub_v2:
        entry = one(
            ApiStageLoggingCollector(),
            context({"apigateway": apigateway, "apigatewayv2": apigatewayv2}),
        )
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {
            "ApiKind": "rest",
            "ApiId": "rest1",
            "Stages": [
                {
                    "StageName": "prod",
                    "AccessLogEnabled": True,
                    "Destination": {"Service": "logs", "InAccount": False},
                },
                {"StageName": "dev", "AccessLogEnabled": False},
            ],
        },
        {
            "ApiKind": "http",
            "ApiId": "http1",
            "Stages": [
                {
                    "StageName": "$default",
                    "AccessLogEnabled": True,
                    "Destination": {"Service": "logs", "InAccount": True},
                }
            ],
        },
    ]
    assert_private(entry.data, "format")


def test_bucket_logging_marks_targets_inside_or_outside_the_inventory():
    s3, stub = stubbed("s3")
    stub.add_response(
        "list_buckets", {"Buckets": [{"Name": "web"}, {"Name": "app-data"}, {"Name": "own-logs"}]}
    )
    for name, logging in (
        ("app-data", {"TargetBucket": FOREIGN_BUCKET, "TargetPrefix": "s3/"}),
        ("own-logs", None),
        ("web", {"TargetBucket": "own-logs", "TargetPrefix": "web/"}),
    ):
        params = {"Bucket": name, "ExpectedBucketOwner": ACCOUNT}
        stub.add_response("get_bucket_location", {}, params)
        stub.add_response(
            "get_bucket_logging", {"LoggingEnabled": logging} if logging else {}, params
        )
    with stub:
        entry = one(BucketLoggingCollector(), context({"s3": s3}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {"Bucket": "app-data", "LoggingEnabled": True, "TargetInAccount": False},
        {"Bucket": "own-logs", "LoggingEnabled": False},
        {"Bucket": "web", "LoggingEnabled": True, "TargetInAccount": True},
    ]
    assert_private(entry.data)


def test_function_logging_flags_default_groups_without_saving_names():
    awslambda, stub = stubbed("lambda")
    stub.add_response(
        "list_functions",
        {
            "Functions": [
                {
                    "FunctionName": "api",
                    "LoggingConfig": {"LogFormat": "Text", "LogGroup": "/aws/lambda/api"},
                },
                {
                    "FunctionName": "etl",
                    "LoggingConfig": {"LogFormat": "JSON", "LogGroup": FOREIGN_GROUP},
                },
                {"FunctionName": "legacy"},
            ]
        },
    )
    with stub:
        entry = one(FunctionLoggingCollector(), context({"lambda": awslambda}))
    assert entry.status is CollectionStatus.collected
    assert plain(entry.data) == [
        {"FunctionName": "api", "LogFormat": "Text", "DefaultLogGroup": True},
        {"FunctionName": "etl", "LogFormat": "JSON", "DefaultLogGroup": False},
        {"FunctionName": "legacy"},
    ]
    assert_private(entry.data)


@pytest.mark.parametrize(
    ("collector", "service", "operation"),
    [
        (FlowLogsCollector, "ec2", "describe_flow_logs"),
        (LoadBalancerLoggingCollector, "elbv2", "describe_load_balancers"),
        (ClassicLoadBalancerLoggingCollector, "elb", "describe_load_balancers"),
        (CloudFrontLoggingCollector, "cloudfront", "list_distributions"),
        (WafLoggingCollector, "wafv2", "list_logging_configurations"),
        (CloudFrontWafLoggingCollector, "wafv2", "list_logging_configurations"),
        (ApiStageLoggingCollector, "apigateway", "get_rest_apis"),
        (BucketLoggingCollector, "s3", "list_buckets"),
        (FunctionLoggingCollector, "lambda", "list_functions"),
    ],
)
def test_a_failed_read_declares_the_key_and_keeps_no_partial_rows(collector, service, operation):
    client, stub = stubbed(service)
    stub.add_client_error(operation, "AccessDenied", "denied", 403)
    with stub:
        entry = one(collector(), context({service: client}))
    assert entry.status is not CollectionStatus.collected
    assert entry.data is None
