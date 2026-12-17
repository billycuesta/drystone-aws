"""Phases 6 to 9 withhold resource and identity names by default; detail mode returns them."""

import pytest

from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.privacy.account_aliases import mask_tool_accounts
from drystone.project.store import create_project
from tests.collect.aws.test_shared_reads import subscription
from tests.mcp.test_administrative_permissions import auth, inline
from tests.mcp.test_alert_chain import (
    OWN_LAMBDA,
    OWN_TOPIC,
    SMS_NUMBER,
    SUB_MARKER,
    SUB_TOKEN,
    WEB_URL,
    collected_subscriptions,
    healthy,
    text_of,
)
from tests.mcp.test_alert_chain import review as sns_review
from tests.mcp.test_data_store_inventory import EAST, buckets, regional
from tests.mcp.test_data_store_inventory import review as store_review
from tests.mcp.test_log_trails import full_rows, start
from tests.mcp.test_reading import (
    call_server_tool,
    entry,
    identity_user,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_workload_inventory import (
    EMPTY,
    REGION,
    functions,
    instance_id,
    instances,
    pages,
)


def test_6_1_workload_names_are_withheld_by_default(tmp_path):
    project = make_project(active_phase="phase-6", regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(
        directory,
        project,
        [
            instances(REGION, {"InstanceId": instance_id(1)}),
            functions(REGION, {"FunctionName": "legacy-function"}),
        ],
    )
    server = build_server(project.slug, base=tmp_path)

    def read(**args):
        return call_server_tool(server, "phase_facts", item_id="6.1", **args)

    default = "\n".join(pages(read))
    assert "legacy-function" not in default
    assert f"Lambda function | {REGION} | unknown | [name " in default
    assert "[[evidence:" in default
    detail = "\n".join(pages(read, detail=True))
    assert "legacy-function" in detail


def test_7_1_store_names_and_evidence_are_withheld_by_default(tmp_path):
    project = make_project(active_phase="phase-7", language="en", regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(
        directory, project, [buckets("example-pii-bucket"), *regional(EAST, populated=True)]
    )
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **args):
        return call_server_tool(server, name, **args)

    default = "\n".join(pages(lambda **args: tool("phase_facts", item_id="7.1", **args)))
    assert "example-pii-bucket" not in default and "example-pii-db" not in default
    assert "Store | s3_bucket | unknown | [name " in default
    assert "[[evidence:" in default
    raw = tool("read_evidence", key="inventory/s3_buckets", region="global")
    assert "example-pii-bucket" not in raw
    assert "example-pii-bucket" in tool(
        "read_evidence", key="inventory/s3_buckets", region="global", detail=True
    )
    detail = "\n".join(
        pages(lambda **args: tool("phase_facts", item_id="7.1", detail=True, **args))
    )
    assert "example-pii-bucket" in detail and "example-pii-db" in detail


def test_8_4_identity_names_are_withheld_and_identity_filter_needs_detail(tmp_path):
    user = identity_user(
        "limited",
        UserPolicyList=[
            inline("Grant", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"})
        ],
    )
    _, _, tool, _ = store_review(
        tmp_path, "en", [entry("iam/authorization_details", "global", auth(user))]
    )
    default = tool("phase_facts", item_id="8.4", page=2)
    assert "limited" not in default
    assert "iam:PutUserPolicy" in default
    assert "[name " in default
    refused = tool("phase_facts", item_id="8.4", identity=user["Arn"])
    assert engine_text("facts.names.identity_filter", "en") in refused
    assert "limited" in tool("phase_facts", detail=True, item_id="8.4", page=2)


def test_9_1_trail_names_are_withheld_by_default(tmp_path):
    _, tool, read = start(tmp_path, "en", full_rows())
    default = "\n".join(pages(lambda **args: tool("phase_facts", item_id="9.1", **args)))
    assert "example-main" not in default and "example-regional" not in default
    assert "[name " in default
    assert "example-main" in "\n".join(pages(read))


@pytest.mark.parametrize("item", ["9.8", "9.9"])
def test_sns_destination_email_shows_in_detail_only_and_other_fields_stay_reduced(tmp_path, item):
    subscriptions = collected_subscriptions(
        [
            subscription(f"{OWN_TOPIC}:{SUB_MARKER}", "email", "alerts@example.com"),
            subscription("PendingConfirmation", "sms", SMS_NUMBER),
            subscription(f"{OWN_TOPIC}:2", "https", WEB_URL),
            subscription(f"{OWN_TOPIC}:3", "lambda", OWN_LAMBDA),
        ]
    )
    _, _, read = sns_review(tmp_path, "en", [*healthy()[:2], subscriptions], item=item)
    default = text_of(read)
    assert "alerts@example.com" not in default
    assert "<email>" in default
    assert "security-alerts" not in default
    for shown in ("***1234", "hooks.example.org"):
        assert shown in default, (item, shown)
    assert OWN_LAMBDA not in default, item
    detail = text_of(read, detail=True)
    assert "alerts@example.com" in detail
    assert "security-alerts" in detail
    for shown in ("***1234", "hooks.example.org", OWN_LAMBDA):
        assert shown in detail, (item, shown)
    for private in (SMS_NUMBER, SUB_TOKEN, "?token", "user:pw"):
        assert private not in default and private not in detail, (item, private)


def test_only_sns_destination_addresses_pass_the_email_mask(tmp_path):
    text = "alerts@example.com owner@example.org"
    assert mask_tool_accounts(text, tmp_path, "000000000000", "en") == "<email> <email>"
    allowed = frozenset({"alerts@example.com"})
    assert (
        mask_tool_accounts(text, tmp_path, "000000000000", "en", allowed)
        == "alerts@example.com <email>"
    )
