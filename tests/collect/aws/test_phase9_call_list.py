"""Closed, read-only call list for the phase 9 shared reads (delivery 1).

Only the calls named here may be made by the phase 9 shared reads. None reads
log contents: no log events, no trail lookups, no bucket objects.
"""

import pytest

from drystone.collect.aws.cloudtrail import TRAIL_PROPERTIES_KEY, TrailPropertiesCollector
from drystone.collect.aws.topic_subscriptions import SUBSCRIPTIONS_KEY, TopicSubscriptionsCollector

PHASE9_SHARED_READ_CALLS = frozenset(
    {
        "cloudtrail:DescribeTrails",
        "sns:ListTopics",
        "sns:ListSubscriptionsByTopic",
    }
)
# Calls that would read log contents, trail events, bucket objects or secrets.
LOG_CONTENT_CALLS = frozenset(
    {
        "logs:FilterLogEvents",
        "logs:GetLogEvents",
        "logs:GetQueryResults",
        "logs:StartQuery",
        "cloudtrail:LookupEvents",
        "s3:GetObject",
        "s3:ListObjects",
        "s3:ListObjectsV2",
        "sns:Publish",
        "sns:GetSubscriptionAttributes",
    }
)
READ_VERBS = ("List", "Describe", "Get")


def test_shared_read_keys_declare_exactly_the_closed_call_list():
    declared = {
        call
        for collector in (TopicSubscriptionsCollector(), TrailPropertiesCollector())
        for calls in collector.produces.values()
        for call in calls
    }
    assert declared == PHASE9_SHARED_READ_CALLS
    assert set(TopicSubscriptionsCollector.produces) == {SUBSCRIPTIONS_KEY}
    assert set(TrailPropertiesCollector.produces) == {TRAIL_PROPERTIES_KEY}


@pytest.mark.parametrize("call", sorted(PHASE9_SHARED_READ_CALLS))
def test_every_shared_read_call_is_a_read_and_not_log_content(call):
    service, action = call.split(":")
    assert action.startswith(READ_VERBS), call
    assert call not in LOG_CONTENT_CALLS
    assert service in {"cloudtrail", "sns"}


def test_shared_read_source_makes_no_forbidden_or_unlisted_dispatch():
    from drystone.collect.aws import cloudtrail, topic_subscriptions
    from tests.collect.aws.test_read_only_api_contract import READ_ONLY, source_violations

    assert READ_ONLY["topic_subscriptions"] == {"list_topics", "list_subscriptions_by_topic"}
    assert READ_ONLY["cloudtrail"] >= {"describe_trails"}
    for module, service in (
        (topic_subscriptions, "topic_subscriptions"),
        (cloudtrail, "cloudtrail"),
    ):
        source = open(module.__file__, encoding="utf-8").read()
        assert source_violations(source, service) == [], module.__name__


PHASE9_LOG_SOURCE_CALLS = frozenset(
    {
        "ec2:DescribeFlowLogs",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "cloudfront:ListDistributions",
        "cloudfront:GetDistributionConfig",
        "wafv2:ListLoggingConfigurations",
        "apigateway:GET",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketLogging",
        "lambda:ListFunctions",
    }
)


def test_log_source_keys_declare_exactly_the_closed_call_list():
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

    collectors = (
        FlowLogsCollector,
        LoadBalancerLoggingCollector,
        ClassicLoadBalancerLoggingCollector,
        CloudFrontLoggingCollector,
        WafLoggingCollector,
        CloudFrontWafLoggingCollector,
        ApiStageLoggingCollector,
        BucketLoggingCollector,
        FunctionLoggingCollector,
    )
    declared = {
        call for collector in collectors for calls in collector.produces.values() for call in calls
    }
    assert declared == PHASE9_LOG_SOURCE_CALLS


@pytest.mark.parametrize("call", sorted(PHASE9_LOG_SOURCE_CALLS))
def test_every_log_source_call_is_a_read_and_not_log_content(call):
    service, action = call.split(":")
    assert action.startswith(READ_VERBS) or action == "GET", call
    assert call not in LOG_CONTENT_CALLS
    assert service in {
        "apigateway",
        "cloudfront",
        "ec2",
        "elasticloadbalancing",
        "lambda",
        "s3",
        "wafv2",
    }


def test_log_source_and_detection_sources_make_no_forbidden_or_unlisted_dispatch():
    from drystone.collect.aws import detection_findings, log_sources
    from tests.collect.aws.test_read_only_api_contract import source_violations

    for module, service in (
        (log_sources, "log_sources"),
        (detection_findings, "detection_findings"),
    ):
        source = open(module.__file__, encoding="utf-8").read()
        assert source_violations(source, service) == [], module.__name__


def test_trail_collector_declares_only_the_bucket_listing_as_an_added_call():
    from drystone.collect.aws.cloudtrail import CloudTrailCollector

    declared = {call for calls in CloudTrailCollector.produces.values() for call in calls}
    assert declared == {
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "s3:ListAllMyBuckets",
    }
