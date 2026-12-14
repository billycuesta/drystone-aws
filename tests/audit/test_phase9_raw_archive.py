"""Phase 9 raw archive (ticket 13): every phase 9 API response is archived as a closed projection.

Real botocore clients with Stubber responses (no network). A capture with private fixtures
(mail, IP, foreign account, foreign bucket and log group, subscriber endpoint, finding title)
must leave none of them in any file under raw/ or in the saved evidence, and an error keeps
only the AWS error code.
"""

import gzip
import json
from collections.abc import Mapping
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.awsrequest import AWSResponse
from botocore.stub import Stubber

from drystone.collect.aws.cloudtrail import TrailPropertiesCollector
from drystone.collect.aws.detection_findings import DetectionFindingsCollector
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
from drystone.collect.aws.topic_subscriptions import TopicSubscriptionsCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_detection_findings import BUCKET, EMAIL, IP, finding
from tests.collect.aws.test_log_source_reads import distribution_config, summary

ACCOUNT = "123456789012"
FOREIGN = "210987654321"
REGION = "us-east-1"
NOW = datetime(2026, 12, 1, tzinfo=UTC)
MAIL = "alice.private@example.com"
FOREIGN_BUCKET = "foreign-sink-private"
FOREIGN_GROUP = "/foreign/private-group"
FOREIGN_GROUP_ARN = f"arn:aws:logs:{REGION}:{FOREIGN}:log-group:{FOREIGN_GROUP}"
ENDPOINT = "https://hooks.example.net/private-endpoint"
TITLE = "Private finding title with payroll"
ALERTS = f"arn:aws:sns:{REGION}:{ACCOUNT}:alerts"
TRAIL = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/org"
LB = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/web/abc"
ACL = f"arn:aws:wafv2:{REGION}:{ACCOUNT}:regional/webacl/one/1"
PRIVATE = (MAIL, IP, FOREIGN, FOREIGN_BUCKET, FOREIGN_GROUP, ENDPOINT, TITLE, EMAIL, BUCKET)


class FixedSession:
    def __init__(self, clients):
        self._clients = clients

    def client(self, *, service_name, region_name, **kwargs):
        return self._clients[service_name]


def stubbed(service):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client(service, region_name=REGION)
    return client, Stubber(client)


def context(clients, recorder):
    return CollectionContext(
        session=FixedSession(clients),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: NOW,
        raw_recorder=recorder,
    )


def plain(value):
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return value


def every_file_text(snapshot: Path) -> dict[str, str]:
    """Decoded text of EVERY file in the snapshot: raw records, evidence and indexes."""
    texts = {}
    for path in sorted(snapshot.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            if path.suffix == ".gz":
                data = gzip.decompress(data)
            texts[path.relative_to(snapshot).as_posix()] = data.decode("utf-8", "replace")
    return texts


def records(snapshot: Path) -> list[dict]:
    out = []
    for path in sorted((snapshot / "raw").rglob("*.json.gz")):
        out.append(json.loads(gzip.decompress(path.read_bytes())))
    return out


def run(project: Path, collector, clients, *, replies=True):
    """Take a real snapshot of one collector; return its directory and evidence entries."""
    project.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        for _, stub in clients.values():
            if replies:
                stack.enter_context(stub)
        result = take_snapshot(
            project,
            context({name: client for name, (client, _) in clients.items()}, None),
            collectors=[collector],
        )
    return project / "snapshots" / result.name, list(result.snapshot.entries)


def scenario_topic_subscriptions():
    sns, stub = stubbed("sns")
    stub.add_response("list_topics", {"Topics": [{"TopicArn": ALERTS}]}, None)
    stub.add_response(
        "list_subscriptions_by_topic",
        {
            "Subscriptions": [
                {
                    "SubscriptionArn": f"{ALERTS}:1",
                    "Owner": FOREIGN,
                    "Protocol": "https",
                    "Endpoint": ENDPOINT,
                }
            ]
        },
        {"TopicArn": ALERTS},
    )
    return TopicSubscriptionsCollector(), {"sns": (sns, stub)}


def scenario_trail_properties():
    cloudtrail, stub = stubbed("cloudtrail")
    stub.add_response(
        "describe_trails",
        {
            "trailList": [
                {
                    "Name": "org",
                    "TrailARN": TRAIL,
                    "HomeRegion": REGION,
                    "IsMultiRegionTrail": True,
                    "IsOrganizationTrail": False,
                    "LogFileValidationEnabled": True,
                    "IncludeGlobalServiceEvents": True,
                    "S3BucketName": FOREIGN_BUCKET,
                    "CloudWatchLogsLogGroupArn": FOREIGN_GROUP_ARN,
                    "KmsKeyId": f"arn:aws:kms:{REGION}:{FOREIGN}:key/private",
                    "SnsTopicARN": ENDPOINT,
                }
            ]
        },
        {"includeShadowTrails": True},
    )
    return TrailPropertiesCollector(), {"cloudtrail": (cloudtrail, stub)}


def scenario_flow_logs():
    ec2, stub = stubbed("ec2")
    stub.add_response(
        "describe_flow_logs",
        {
            "FlowLogs": [
                {
                    "FlowLogId": "fl-1",
                    "ResourceId": "vpc-1",
                    "TrafficType": "ALL",
                    "LogDestinationType": "cloud-watch-logs",
                    "LogDestination": FOREIGN_GROUP_ARN,
                    "FlowLogStatus": "ACTIVE",
                    "DeliverLogsStatus": "SUCCESS",
                    "MaxAggregationInterval": 600,
                    "Tags": [{"Key": "owner", "Value": MAIL}],
                }
            ]
        },
    )
    return FlowLogsCollector(), {"ec2": (ec2, stub)}


def scenario_elbv2():
    elbv2, stub = stubbed("elbv2")
    stub.add_response(
        "describe_load_balancers",
        {"LoadBalancers": [{"LoadBalancerArn": LB, "Type": "application", "DNSName": MAIL}]},
    )
    stub.add_response(
        "describe_load_balancer_attributes",
        {
            "Attributes": [
                {"Key": "access_logs.s3.enabled", "Value": "true"},
                {"Key": "access_logs.s3.bucket", "Value": FOREIGN_BUCKET},
                {"Key": "access_logs.s3.prefix", "Value": MAIL},
                {"Key": "connection_logs.s3.enabled", "Value": "false"},
            ]
        },
        {"LoadBalancerArn": LB},
    )
    return LoadBalancerLoggingCollector(), {"elbv2": (elbv2, stub)}


def scenario_classic_elb():
    elb, stub = stubbed("elb")
    stub.add_response(
        "describe_load_balancers",
        {"LoadBalancerDescriptions": [{"LoadBalancerName": "classic", "DNSName": ENDPOINT}]},
    )
    stub.add_response(
        "describe_load_balancer_attributes",
        {
            "LoadBalancerAttributes": {
                "AccessLog": {
                    "Enabled": True,
                    "S3BucketName": FOREIGN_BUCKET,
                    "S3BucketPrefix": MAIL,
                    "EmitInterval": 5,
                }
            }
        },
        {"LoadBalancerName": "classic"},
    )
    return ClassicLoadBalancerLoggingCollector(), {"elb": (elb, stub)}


def scenario_cloudfront():
    cloudfront, stub = stubbed("cloudfront")
    stub.add_response(
        "list_distributions",
        {
            "DistributionList": {
                "Marker": "",
                "MaxItems": 100,
                "IsTruncated": False,
                "Quantity": 1,
                "Items": [summary("EDIST1")],
            }
        },
    )
    logging = {
        "Enabled": True,
        "IncludeCookies": False,
        "Bucket": f"{FOREIGN_BUCKET}.s3.amazonaws.com",
        "Prefix": MAIL,
    }
    stub.add_response(
        "get_distribution_config",
        {"ETag": "E1", "DistributionConfig": distribution_config(logging)["DistributionConfig"]},
        {"Id": "EDIST1"},
    )
    return CloudFrontLoggingCollector(), {"cloudfront": (cloudfront, stub)}


def scenario_waf():
    wafv2, stub = stubbed("wafv2")
    stub.add_response(
        "list_logging_configurations",
        {
            "LoggingConfigurations": [
                {
                    "ResourceArn": ACL,
                    "LogDestinationConfigs": [FOREIGN_GROUP_ARN],
                    "RedactedFields": [{"SingleHeader": {"Name": MAIL}}],
                }
            ]
        },
        {"Scope": "REGIONAL"},
    )
    return WafLoggingCollector(), {"wafv2": (wafv2, stub)}


def scenario_cloudfront_waf():
    wafv2, stub = stubbed("wafv2")
    stub.add_response(
        "list_logging_configurations",
        {
            "LoggingConfigurations": [
                {
                    "ResourceArn": f"arn:aws:wafv2:{REGION}:{ACCOUNT}:global/webacl/two/2",
                    "LogDestinationConfigs": [f"arn:aws:s3:::{FOREIGN_BUCKET}"],
                }
            ]
        },
        {"Scope": "CLOUDFRONT"},
    )
    return CloudFrontWafLoggingCollector(), {"wafv2": (wafv2, stub)}


def scenario_api_stages():
    apigateway, rest = stubbed("apigateway")
    apigatewayv2, http = stubbed("apigatewayv2")
    rest.add_response("get_rest_apis", {"items": [{"id": "rest1", "name": TITLE}]})
    rest.add_response(
        "get_stages",
        {
            "item": [
                {
                    "stageName": "prod",
                    "accessLogSettings": {"destinationArn": FOREIGN_GROUP_ARN, "format": MAIL},
                    "variables": {"token": IP},
                }
            ]
        },
        {"restApiId": "rest1"},
    )
    http.add_response(
        "get_apis",
        {
            "Items": [
                {
                    "ApiId": "http1",
                    "Name": TITLE,
                    "ProtocolType": "HTTP",
                    "RouteSelectionExpression": "$request.method $request.path",
                }
            ]
        },
    )
    http.add_response(
        "get_stages",
        {
            "Items": [
                {
                    "StageName": "$default",
                    "AccessLogSettings": {"DestinationArn": FOREIGN_GROUP_ARN},
                    "StageVariables": {"endpoint": ENDPOINT},
                }
            ]
        },
        {"ApiId": "http1"},
    )
    return (
        ApiStageLoggingCollector(),
        {"apigateway": (apigateway, rest), "apigatewayv2": (apigatewayv2, http)},
    )


def scenario_bucket_logging():
    s3, stub = stubbed("s3")
    stub.add_response("list_buckets", {"Buckets": [{"Name": "web"}, {"Name": "own-logs"}]})
    for name, logging in (
        ("own-logs", None),
        ("web", {"TargetBucket": FOREIGN_BUCKET, "TargetPrefix": MAIL}),
    ):
        params = {"Bucket": name, "ExpectedBucketOwner": ACCOUNT}
        stub.add_response("get_bucket_location", {}, params)
        stub.add_response(
            "get_bucket_logging", {"LoggingEnabled": logging} if logging else {}, params
        )
    return BucketLoggingCollector(), {"s3": (s3, stub)}


def scenario_functions():
    awslambda, stub = stubbed("lambda")
    stub.add_response(
        "list_functions",
        {
            "Functions": [
                {
                    "FunctionName": "etl",
                    "Description": MAIL,
                    "Role": f"arn:aws:iam::{FOREIGN}:role/private",
                    "LoggingConfig": {"LogFormat": "JSON", "LogGroup": FOREIGN_GROUP},
                }
            ]
        },
    )
    return FunctionLoggingCollector(), {"lambda": (awslambda, stub)}


def scenario_detection():
    guard, g_stub = stubbed("guardduty")
    hub, h_stub = stubbed("securityhub")
    config, c_stub = stubbed("config")
    g_stub.add_response("list_detectors", {"DetectorIds": ["d1"]}, None)
    g_stub.add_response(
        "get_detector",
        {"Status": "ENABLED", "ServiceRole": f"arn:aws:iam::{FOREIGN}:role/guard"},
        None,
    )
    g_stub.add_response(
        "get_findings_statistics",
        {"FindingStatistics": {"CountBySeverity": {"7.5": 1}}},
        None,
    )
    h_stub.add_response(
        "get_findings",
        {"Findings": [finding("HIGH", "NEW", "TTPs/Discovery", "2026-11-30T00:00:00Z")]},
        None,
    )
    c_stub.add_response(
        "describe_compliance_by_config_rule",
        {
            "ComplianceByConfigRules": [
                {"ConfigRuleName": MAIL, "Compliance": {"ComplianceType": "NON_COMPLIANT"}}
            ]
        },
        None,
    )
    c_stub.add_response(
        "describe_delivery_channels",
        {
            "DeliveryChannels": [
                {"name": "default", "s3BucketName": FOREIGN_BUCKET, "snsTopicARN": ENDPOINT}
            ]
        },
        None,
    )
    c_stub.add_response(
        "describe_delivery_channel_status",
        {
            "DeliveryChannelsStatus": [
                {"name": "default", "configSnapshotDeliveryInfo": {"lastStatus": "SUCCESS"}}
            ]
        },
        None,
    )
    c_stub.add_response(
        "describe_configuration_aggregators",
        {
            "ConfigurationAggregators": [
                {
                    "ConfigurationAggregatorName": MAIL,
                    "AccountAggregationSources": [{"AccountIds": [FOREIGN], "AllAwsRegions": True}],
                }
            ]
        },
        None,
    )
    clients = {
        "guardduty": (guard, g_stub),
        "securityhub": (hub, h_stub),
        "config": (config, c_stub),
    }
    return DetectionFindingsCollector(), clients


SCENARIOS = (
    scenario_topic_subscriptions,
    scenario_trail_properties,
    scenario_flow_logs,
    scenario_elbv2,
    scenario_classic_elb,
    scenario_cloudfront,
    scenario_waf,
    scenario_cloudfront_waf,
    scenario_api_stages,
    scenario_bucket_logging,
    scenario_functions,
    scenario_detection,
)


def test_every_phase9_read_is_archived_and_no_private_string_survives(tmp_path):
    archived = set()
    entries = []
    for index, build in enumerate(SCENARIOS):
        collector, clients = build()
        snapshot, found = run(tmp_path / f"capture-{index}", collector, clients)
        entries += found
        for record in records(snapshot):
            archived.add((record["collector"], record["service"], record["operation"]))
        texts = every_file_text(snapshot)
        assert any(p.startswith("raw/") for p in texts) and any(
            not p.startswith("raw/") for p in texts
        )
        for path, text in texts.items():
            assert not [value for value in PRIVATE if value in text], path
    evidence = json.dumps(
        [
            {
                "key": entry.key,
                "data": plain(entry.data),
                "error_code": entry.error_code,
                "error_message": entry.error_message,
            }
            for entry in entries
        ]
    )
    assert not [value for value in PRIVATE if value in evidence]
    assert archived == {
        ("topic_subscriptions", "sns", "ListTopics"),
        ("topic_subscriptions", "sns", "ListSubscriptionsByTopic"),
        ("cloudtrail", "cloudtrail", "DescribeTrails"),
        ("flow_logs", "ec2", "DescribeFlowLogs"),
        ("elbv2_logging", "elbv2", "DescribeLoadBalancers"),
        ("elbv2_logging", "elbv2", "DescribeLoadBalancerAttributes"),
        ("elb_logging", "elb", "DescribeLoadBalancers"),
        ("elb_logging", "elb", "DescribeLoadBalancerAttributes"),
        ("cloudfront_logging", "cloudfront", "ListDistributions"),
        ("cloudfront_logging", "cloudfront", "GetDistributionConfig"),
        ("waf_logging", "wafv2", "ListLoggingConfigurations"),
        ("cloudfront_waf_logging", "wafv2", "ListLoggingConfigurations"),
        ("api_stage_logging", "apigateway", "GetRestApis"),
        ("api_stage_logging", "apigateway", "GetStages"),
        ("api_stage_logging", "apigatewayv2", "GetApis"),
        ("api_stage_logging", "apigatewayv2", "GetStages"),
        ("bucket_logging", "s3", "ListBuckets"),
        ("bucket_logging", "s3", "GetBucketLocation"),
        ("bucket_logging", "s3", "GetBucketLogging"),
        ("function_logging", "lambda", "ListFunctions"),
        ("detection_findings", "guardduty", "ListDetectors"),
        ("detection_findings", "guardduty", "GetDetector"),
        ("detection_findings", "guardduty", "GetFindingsStatistics"),
        ("detection_findings", "securityhub", "GetFindings"),
        ("detection_findings", "config", "DescribeComplianceByConfigRule"),
        ("detection_findings", "config", "DescribeDeliveryChannels"),
        ("detection_findings", "config", "DescribeDeliveryChannelStatus"),
        ("detection_findings", "config", "DescribeConfigurationAggregators"),
    }


def test_raw_records_keep_the_closed_field_lists(tmp_path):
    collector, clients = scenario_trail_properties()
    snapshot, _ = run(tmp_path, collector, clients)
    (trail,) = records(snapshot)
    (row,) = trail["response"]["trailList"]
    assert set(row) == {
        "TrailARN",
        "HomeRegion",
        "IsMultiRegionTrail",
        "IsOrganizationTrail",
        "LogFileValidationEnabled",
        "IncludeGlobalServiceEvents",
        "KmsEncrypted",
        "KmsKeyInAccount",
    }
    assert row["KmsKeyInAccount"] is False and row["TrailARN"] == TRAIL


def refuse_every_call(client):
    """Every call on this client is refused by AWS with a message that names private data."""

    def refuse(**_):
        parsed = {
            "Error": {"Code": "AccessDenied", "Message": f"denied for {MAIL} on {FOREIGN}"},
            "ResponseMetadata": {"HTTPStatusCode": 403},
        }
        return AWSResponse(None, 403, {}, None), parsed

    client.meta.events.register("before-call.*.*", refuse)


def test_failed_reads_keep_only_the_aws_error_code(tmp_path):
    for index, build in enumerate(SCENARIOS):
        collector, clients = build()
        project = tmp_path / f"error-{index}"
        for client, _ in clients.values():
            refuse_every_call(client)
        snapshot, entries = run(project, collector, clients, replies=False)
        assert entries and all(e.status is not CollectionStatus.collected for e in entries)
        assert {e.error_code for e in entries} == {"AccessDenied"}, index
        assert {e.error_message for e in entries} == {"AccessDenied"}, index
        for path, text in every_file_text(snapshot).items():
            assert MAIL not in text and FOREIGN not in text, path
        for record in records(snapshot):
            assert record["error"] == {"code": "AccessDenied"}, record["operation"]


def test_websocket_apis_are_labelled_by_protocol_type():
    apigateway, rest = stubbed("apigateway")
    apigatewayv2, http = stubbed("apigatewayv2")
    rest.add_response("get_rest_apis", {"items": []})
    http.add_response(
        "get_apis",
        {
            "Items": [
                {
                    "ApiId": "ws1",
                    "Name": "ws",
                    "ProtocolType": "WEBSOCKET",
                    "RouteSelectionExpression": "$request.body.action",
                },
                {
                    "ApiId": "http1",
                    "Name": "http",
                    "ProtocolType": "HTTP",
                    "RouteSelectionExpression": "$request.method $request.path",
                },
            ]
        },
    )
    http.add_response("get_stages", {"Items": []}, {"ApiId": "ws1"})
    http.add_response("get_stages", {"Items": []}, {"ApiId": "http1"})
    with rest, http:
        (entry,) = ApiStageLoggingCollector().collect(
            context({"apigateway": apigateway, "apigatewayv2": apigatewayv2}, None)
        )
    assert {row["ApiId"]: row["ApiKind"] for row in plain(entry.data)} == {
        "ws1": "websocket",
        "http1": "http",
    }
