"""Items 9.5 and 9.11 through the in-memory MCP client over saved synthetic evidence.

Network, service and bucket log sources are judged from saved configuration only. A
source whose logging state is not saved is unknown, never off, and a failed source is a
declared limit. Centralization is shown from destination classes with no names, and is
never a finding. Foreign account identifiers, subscriber addresses and IPs must never
reach output, in English or Spanish.
"""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.phases.loader import get_item_title, get_phase
from drystone.project.store import create_project
from tests.mcp.test_data_store_inventory import EAST, buckets, inventory, regions, saved
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot
from tests.mcp.test_workload_inventory import pages

ACCOUNT = "000000000000"
FLOW = "ec2/flow_logs"
ELBV2 = "elbv2/load_balancer_logging"
ELB = "elb/load_balancer_logging"
CLOUDFRONT = "cloudfront/distribution_logging"
CF_WAF = "wafv2/cloudfront_logging"
WAF = "wafv2/regional_logging"
WAF_ACLS = "wafv2/regional_web_acls"
CF_ACLS = "wafv2/cloudfront_web_acls"
API = "apigateway/stage_logging"
BUCKET_LOGGING = "s3/bucket_logging"
FUNCTIONS = "lambda/function_logging"
INV_CF = "inventory/cloudfront_distributions"
ACTIONS = {
    FLOW: "ec2:DescribeFlowLogs",
    ELBV2: "elasticloadbalancing:DescribeLoadBalancerAttributes",
    ELB: "elasticloadbalancing:DescribeLoadBalancerAttributes",
    CLOUDFRONT: "cloudfront:GetDistributionConfig",
    CF_WAF: "wafv2:ListLoggingConfigurations",
    WAF: "wafv2:ListLoggingConfigurations",
    WAF_ACLS: "wafv2:ListWebACLs",
    CF_ACLS: "wafv2:ListWebACLs",
    API: "apigateway:GET",
    BUCKET_LOGGING: "s3:GetBucketLogging",
    FUNCTIONS: "lambda:ListFunctions",
    INV_CF: "cloudfront:ListDistributions",
}
PRIVATE = "owner.private@example.com 203.0.113.77 999999999999 partner-sink-bucket"
FOREIGN_GROUP = "arn:aws:logs:us-east-1:999999999999:log-group:partner-sink"
OWN_GROUP = f"arn:aws:logs:{EAST}:{ACCOUNT}:log-group:app-access"
LB_ARN = f"arn:aws:elasticloadbalancing:{EAST}:{ACCOUNT}:loadbalancer/app/web/abc123"
ACL_A = f"arn:aws:wafv2:{EAST}:{ACCOUNT}:regional/webacl/acl-a/1"
ACL_B = f"arn:aws:wafv2:{EAST}:{ACCOUNT}:regional/webacl/acl-b/2"


def entry(key, region, data, *, status="collected"):
    if status != "collected":
        return saved(key, region, None, ACTIONS[key], status).model_copy(
            update={"error_message": PRIVATE}
        )
    return saved(key, region, data, ACTIONS[key], status)


def healthy():
    return [
        entry(
            FLOW,
            EAST,
            [
                {
                    "FlowLogId": "fl-1",
                    "ResourceKind": "vpc",
                    "TrafficType": "ALL",
                    "Active": True,
                    "DeliveryOk": True,
                    "Destination": {"Service": "logs", "InAccount": True},
                },
                {
                    "FlowLogId": "fl-2",
                    "ResourceKind": "subnet",
                    "TrafficType": "REJECT",
                    "Active": True,
                    "DeliveryOk": False,
                    "Destination": {"Service": "s3"},
                },
            ],
        ),
        entry(
            ELBV2,
            EAST,
            [
                {
                    "LoadBalancerArn": LB_ARN,
                    "Type": "application",
                    "AccessLogsEnabled": True,
                    "ConnectionLogsEnabled": False,
                }
            ],
        ),
        entry(ELB, EAST, [{"LoadBalancerName": "legacy", "AccessLogEnabled": False}]),
        entry(
            WAF_ACLS,
            EAST,
            [{"ARN": ACL_A, "Name": "acl-a"}, {"ARN": ACL_B, "Name": "acl-b"}],
        ),
        entry(
            WAF,
            EAST,
            [
                {
                    "ResourceArn": ACL_A,
                    "Destinations": [{"Service": "logs", "InAccount": True}],
                }
            ],
        ),
        entry(CF_ACLS, "global", []),
        entry(CF_WAF, "global", []),
        entry(
            API,
            EAST,
            [
                {
                    "ApiKind": "rest",
                    "ApiId": "a1b2",
                    "Stages": [
                        {
                            "StageName": "prod",
                            "AccessLogEnabled": True,
                            "Destination": {"Service": "logs", "InAccount": False},
                        }
                    ],
                },
                {
                    "ApiKind": "http",
                    "ApiId": "h1",
                    "Stages": [{"StageName": "dev", "AccessLogEnabled": False}],
                },
            ],
        ),
        entry(
            FUNCTIONS,
            EAST,
            [
                {"FunctionName": "billing", "LogFormat": "JSON", "DefaultLogGroup": False},
                {"FunctionName": "cron", "DefaultLogGroup": True},
            ],
        ),
        entry(
            CLOUDFRONT,
            "global",
            [{"Id": "E1", "LoggingEnabled": True}, {"Id": "E2"}],
        ),
        entry(
            BUCKET_LOGGING,
            "global",
            [
                {"Bucket": "logs-archive", "LoggingEnabled": True, "TargetInAccount": True},
                {"Bucket": "far-bucket"},
            ],
        ),
    ]


def review(tmp_path, language, entries, *, item="9.5"):
    project = make_project(account_id=ACCOUNT, language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    inventory_snapshot = save_full_snapshot(
        directory,
        project,
        [
            regions(EAST),
            buckets("logs-archive", "far-bucket"),
            saved(INV_CF, "global", inventory([{"Id": "E1"}, {"Id": "E2"}]), ACTIONS[INV_CF]),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    save_full_snapshot(directory, project, entries, inventory_snapshot=inventory_snapshot)
    server = build_server(project.slug, base=tmp_path)

    def tool(tool_name, **kwargs):
        return call_server_tool(server, tool_name, **kwargs)

    tool("phase_start", phase_id=1)
    tool("phase_start", phase_id=9)
    return directory, lambda **kwargs: tool("phase_facts", detail=True, item_id=item, **kwargs)


def text_of(read, **kwargs):
    return "\n".join(pages(read, **kwargs))


def line_with(text, needle):
    lines = [line for line in text.splitlines() if needle in line]
    assert lines, needle
    return lines[0]


def proposals(directory):
    return [
        entry.proposal
        for entry in read_logbook(directory).findings().values()
        if entry.proposal.item_id in ("9.5", "9.11")
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_5_page_one_summarizes_families_and_declares_limits(tmp_path, language):
    es = language == "es"
    _, read = review(tmp_path, language, healthy(), item="9.5")
    first, *rest = pages(read)
    assert ("Página 1 de" if es else "Page 1 of") in first
    text = "\n".join([first, *rest])
    for family in (
        "flow_logs",
        "load_balancers",
        "cloudfront",
        "waf",
        "api",
        "buckets",
        "functions",
    ):
        assert engine_text(f"logsrc.family.{family}", language) in text
    assert engine_text("logsrc.limit.unknown_not_off", language) in text
    assert PRIVATE not in text and "999999999999" not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_absent_logging_state_is_unknown_never_off(tmp_path, language):
    _, read = review(tmp_path, language, healthy(), item="9.5")
    text = text_of(read)
    distribution = line_with(text, "E2")
    assert engine_text("logsrc.state.unknown", language) in distribution
    assert engine_text("logsrc.state.off", language) not in distribution
    bucket = line_with(text, "far-bucket")
    assert engine_text("logsrc.state.unknown", language) in bucket
    assert engine_text("logsrc.state.off", language) not in bucket


def test_waf_acl_missing_from_logging_list_is_off_when_acl_inventory_lists_it(tmp_path):
    _, read = review(tmp_path, "en", healthy(), item="9.5")
    text = text_of(read)
    assert engine_text("logsrc.state.off", "en") in line_with(text, "acl-b")
    assert engine_text("logsrc.state.on", "en") in line_with(text, "acl-a")


def test_failed_source_is_a_declared_limit_never_read_as_clean(tmp_path):
    failed = [
        entry(ELBV2, EAST, None, status="error") if row.key == ELBV2 else row for row in healthy()
    ]
    _, read = review(tmp_path, "en", failed, item="9.5")
    text = text_of(read)
    assert engine_text("logsrc.status.error", "en") in text
    assert "app/web/abc123" not in text and PRIVATE not in text
    assert f"{ELBV2} in {EAST} is {engine_text('logsrc.status.error', 'en')}" in text


def test_flow_log_delivery_error_and_unflagged_s3_destination_are_shown(tmp_path):
    _, read = review(tmp_path, "en", healthy(), item="9.5")
    text = text_of(read)
    failing = line_with(text, "fl-2")
    assert engine_text("logsrc.state.error", "en") in failing
    assert engine_text("logsrc.account.unflagged", "en") in failing
    assert engine_text("logsrc.state.on", "en") in line_with(text, "fl-1")


def test_9_5_filters_are_exact_and_checked(tmp_path):
    _, read = review(tmp_path, "en", healthy(), item="9.5")
    regional = text_of(read, region=EAST)
    assert "fl-1" in regional and "E1" not in regional
    flows = text_of(read, resource_type="flow_logs")
    assert "fl-1" in flows and "billing" not in flows
    assert engine_text("logsrc.resource_type.invalid", "en")[:20] in read(resource_type="x")
    assert engine_text("logsrc.filters_only", "en")[:20] in read(topic="x")


def test_9_11_destination_classes_and_positions_are_shown_without_names(tmp_path):
    _, read = review(tmp_path, "en", healthy(), item="9.11")
    text = text_of(read)
    assert engine_text("central.class.logs", "en") in text
    assert engine_text("logsrc.account.outside", "en") in text
    assert engine_text("logsrc.account.own", "en") in text
    assert "999999999999" not in text and "partner-sink" not in text
    assert PRIVATE not in text and FOREIGN_GROUP not in text


def test_9_5_and_9_11_never_propose_findings(tmp_path):
    failed = [entry(FLOW, EAST, None, status="error")]
    directory, read = review(tmp_path / "gaps", "en", failed, item="9.11")
    text_of(read)
    assert proposals(directory) == []


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_11_declares_trail_limits_when_trail_evidence_is_missing(tmp_path, language):
    _, read = review(tmp_path, language, healthy(), item="9.11")
    text = text_of(read)
    assert "cloudtrail/trail_properties" in text
    assert engine_text("logsrc.limit.centralization_optional", language) in text


def test_9_5_9_11_have_catalog_items_with_spanish_titles_and_no_inspector_or_macie():
    items = {item.id: item for item in get_phase("phase-9").items}
    for item_id in ("9.5", "9.11"):
        assert item_id in items
        assert get_item_title(item_id, "es")
        keys = {reference.key for reference in items[item_id].evidence}
        assert not [key for key in keys if key.startswith(("inspector2/", "macie2/"))]
        assert FLOW in keys or item_id == "9.11"


# Block B polish (ticket 14, review 07): RED tests for findings 2, 3, 4, 5, 7, 9 and 10.
SECOND = "eu-west-1"


def gap(language, key, where, status):
    return engine_text(
        "logsrc.limit.gap",
        language,
        key=key,
        regions=where,
        status=engine_text(f"logsrc.status.{status}", language),
    )


def replaced(entries, key, new):
    return [new if row.key == key else row for row in entries]


def review_in(tmp_path, language, entries, region_names, *, item):
    project = make_project(account_id=ACCOUNT, language=language, regions=tuple(region_names))
    directory = create_project(project, base=tmp_path)
    inventory_snapshot = save_full_snapshot(
        directory,
        project,
        [
            regions(*region_names),
            buckets("logs-archive", "far-bucket"),
            saved(INV_CF, "global", inventory([{"Id": "E1"}, {"Id": "E2"}]), ACTIONS[INV_CF]),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    save_full_snapshot(directory, project, entries, inventory_snapshot=inventory_snapshot)
    server = build_server(project.slug, base=tmp_path)

    def tool(tool_name, **kwargs):
        return call_server_tool(server, tool_name, **kwargs)

    tool("phase_start", phase_id=1)
    tool("phase_start", phase_id=9)
    return lambda **kwargs: tool("phase_facts", detail=True, item_id=item, **kwargs)


@pytest.mark.parametrize("language", ["en", "es"])
def test_unreadable_waf_logging_makes_acls_unknown_never_off(tmp_path, language):
    failed = replaced(healthy(), WAF, entry(WAF, EAST, None, status="error"))
    _, read = review(tmp_path, language, failed, item="9.5")
    text = text_of(read)
    for name in ("acl-a", "acl-b"):
        row = line_with(text, name)
        assert engine_text("logsrc.state.unknown", language) in row
        assert engine_text("logsrc.state.off", language) not in row
    assert gap(language, WAF, EAST, "error") in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_absent_classic_or_access_logging_is_not_labelled_off(tmp_path, language):
    changed = replaced(
        healthy(),
        CLOUDFRONT,
        entry(CLOUDFRONT, "global", [{"Id": "E1", "LoggingEnabled": False}]),
    )
    changed = replaced(
        changed,
        API,
        entry(
            API,
            EAST,
            [
                {
                    "ApiKind": "http",
                    "ApiId": "h1",
                    "Stages": [{"StageName": "dev", "AccessLogEnabled": False}],
                }
            ],
        ),
    )
    _, read = review(tmp_path, language, changed, item="9.5")
    text = text_of(read)
    distribution = line_with(text, "| E1 |")
    assert engine_text("logsrc.state.not_classic", language) in distribution
    assert engine_text("logsrc.state.off", language) not in distribution
    stage = line_with(text, "h1/dev")
    assert engine_text("logsrc.state.no_access", language) in stage
    assert engine_text("logsrc.state.off", language) not in stage
    assert engine_text("logsrc.limit.cloudfront_classic", language) in text
    assert engine_text("logsrc.limit.api_access", language) in text


def test_spanish_detail_texts_are_translated_not_english(tmp_path):
    import re

    missing_from_read = replaced(
        healthy(), CLOUDFRONT, entry(CLOUDFRONT, "global", [{"Id": "E1", "LoggingEnabled": True}])
    )
    _, read = review(tmp_path, "es", missing_from_read, item="9.5")
    text = text_of(read)
    assert not re.search(r"\b(classic|default group|custom group|not in the logging read)\b", text)
    assert engine_text("logsrc.detail.classic", "es") in text
    assert engine_text("logsrc.detail.not_in_read", "es") in text
    assert engine_text("logsrc.detail.default_group", "es") in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_page_one_declares_known_limits_and_corrected_s3_text(tmp_path, language):
    _, read = review(tmp_path, language, healthy(), item="9.5")
    first = pages(read)[0]
    for name in ("waf_scope", "flow_expiry", "s3_account", "cloudfront_classic", "api_access"):
        assert engine_text(f"logsrc.limit.{name}", language) in first
    assert "bucket access" in engine_text("logsrc.limit.s3_account", "en")


@pytest.mark.parametrize("language", ["en", "es"])
def test_unreadable_bucket_logging_leaves_buckets_unknown_and_declared(tmp_path, language):
    failed = replaced(
        healthy(), BUCKET_LOGGING, entry(BUCKET_LOGGING, "global", None, status="error")
    )
    _, read = review(tmp_path, language, failed, item="9.5")
    text = text_of(read)
    for name in ("logs-archive", "far-bucket"):
        row = line_with(text, name)
        assert engine_text("logsrc.state.unknown", language) in row
        assert engine_text("logsrc.state.off", language) not in row
    assert gap(language, BUCKET_LOGGING, "global", "error") in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_snapshot_without_new_keys_declares_not_collected_without_error(tmp_path, language):
    older = [row for row in healthy() if row.key not in (WAF_ACLS, FUNCTIONS)]
    _, read = review(tmp_path, language, older, item="9.5")
    text = text_of(read)
    assert gap(language, WAF_ACLS, EAST, "not_collected") in text
    assert gap(language, FUNCTIONS, EAST, "not_collected") in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_page_one_groups_limits_by_key_and_state_across_regions(tmp_path, language):
    read = review_in(tmp_path, language, [], (EAST, SECOND), item="9.5")
    text = text_of(read)
    regions_text = ", ".join(sorted((EAST, SECOND)))
    expected = gap(language, FLOW, regions_text, "not_collected")
    assert expected in text
    assert sum(FLOW in line for line in text.splitlines()) == 1
