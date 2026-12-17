"""Items 9.8, 9.9 and 9.12 through the in-memory MCP client over saved synthetic evidence.

Alarms, filters and topics come from configuration already collected for phase 9. A
chain counts only when the filter pattern names a family event, an active alarm on the
filter's metric exists and that alarm has an action. Subscriber endpoints, foreign
topic names and foreign account identifiers must never reach output, in English or
Spanish. Item 9.12 is a lead only and never a finding.
"""

from datetime import timedelta

import boto3
import pytest
from botocore.stub import Stubber

from drystone.collect.aws.topic_subscriptions import TopicSubscriptionsCollector
from drystone.collect.base import CollectionContext
from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from drystone.mcp.server import build_server
from drystone.phases.loader import get_item_title, get_phase
from drystone.project.store import create_project
from tests.collect.aws.test_shared_reads import FixedSession, subscription
from tests.mcp.test_data_store_inventory import EAST, regions, saved
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot
from tests.mcp.test_workload_inventory import pages

FILTERS = "cloudwatch/metric_filters"
ALARMS = "cloudwatch/metric_alarms"
TOPICS = "sns/topic_subscriptions"
ACTIONS = {
    FILTERS: "logs:DescribeMetricFilters",
    ALARMS: "cloudwatch:DescribeAlarms",
    TOPICS: "sns:ListSubscriptionsByTopic",
}
ACCOUNT = "000000000000"
OWN_TOPIC = f"arn:aws:sns:{EAST}:{ACCOUNT}:security-alerts"
EMPTY_TOPIC = f"arn:aws:sns:{EAST}:{ACCOUNT}:nobody-listens"
PENDING_TOPIC = f"arn:aws:sns:{EAST}:{ACCOUNT}:pending-only"
FOREIGN_TOPIC = "arn:aws:sns:us-east-1:999999999999:partner-topic"
PATTERN_TAMPER = '{ ($.eventName = "StopLogging") || ($.eventName = "DeleteTrail") }'
PATTERN_ROOT = '{ $.userIdentity.type = "Root" && $.eventType != "AwsServiceEvent" }'
PATTERN_LOGIN = '{ ($.eventName = "ConsoleLogin") }'
PATTERN_OTHER = '{ ($.eventName = "DescribeInstances") }'
PRIVATE_EMAIL = "alice.private@example.com"
PRIVATE_IP = "203.0.113.77"
PRIVATE = f"{PRIVATE_EMAIL} {PRIVATE_IP} 999999999999 partner-topic"


def entry(key, region, data, *, status="collected"):
    if status != "collected":
        return saved(key, region, None, ACTIONS[key], status).model_copy(
            update={"error_message": PRIVATE}
        )
    return saved(key, region, data, ACTIONS[key], status)


def metric_filter(name, pattern, metric, region=EAST):
    return {
        "filterName": name,
        "filterPattern": pattern,
        "logGroupName": f"{name}-group",
        "metricTransformations": [{"metricName": metric, "metricNamespace": "Audit"}],
    }


def filters(rows, region=EAST, *, status="collected"):
    return entry(FILTERS, region, rows, status=status)


def alarm(name, metric, actions, *, enabled=True):
    return {
        "AlarmName": name,
        "MetricName": metric,
        "Namespace": "Audit",
        "ActionsEnabled": enabled,
        "AlarmActions": list(actions),
    }


def alarms(rows, region=EAST):
    return entry(ALARMS, region, rows)


def topic(arn, *, confirmed=0, pending=0, endpoint=None):
    subscriptions = []
    if confirmed:
        subscriptions.append({"Protocol": "email", "State": "confirmed", "Count": confirmed})
    if pending:
        subscriptions.append({"Protocol": "email", "State": "pending", "Count": pending})
    if endpoint:
        subscriptions[0]["Endpoint"] = endpoint
    return {"TopicArn": arn, "Subscriptions": subscriptions}


def topics(rows, region=EAST):
    return entry(TOPICS, region, rows)


def healthy(region=EAST):
    return [
        filters(
            [
                metric_filter("tamper", PATTERN_TAMPER, "Tamper"),
                metric_filter("root", PATTERN_ROOT, "Root"),
                metric_filter("login", PATTERN_LOGIN, "Login"),
            ],
            region,
        ),
        alarms(
            [
                alarm("tamper-alarm", "Tamper", [OWN_TOPIC]),
                alarm("root-alarm", "Root", [OWN_TOPIC]),
                alarm("login-alarm", "Login", [OWN_TOPIC]),
            ],
            region,
        ),
        topics([topic(OWN_TOPIC, confirmed=1)], region),
    ]


def review(tmp_path, language, entries, *, enabled=(EAST,), item="9.8"):
    project = make_project(account_id=ACCOUNT, language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    inventory = save_full_snapshot(
        directory,
        project,
        [regions(*enabled)],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    save_full_snapshot(directory, project, entries, inventory_snapshot=inventory)
    server = build_server(project.slug, base=tmp_path)

    def tool(tool_name, **kwargs):
        return call_server_tool(server, tool_name, **kwargs)

    tool("phase_start", phase_id=1)
    tool("phase_start", phase_id=9)
    return directory, tool, lambda **kwargs: tool("phase_facts", item_id=item, **kwargs)


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    ("family", "pattern"),
    [
        ("network", '{ $.eventName = "ReplaceRouteTableAssociation" }'),
        ("log_tampering", '{ $.eventName = "PutConfigurationRecorder" }'),
        ("organization", '{ $.eventName = "LeaveOrganization" }'),
        ("storage_policy", '{ $.eventName = "PutBucketReplication" }'),
        ("unauthorized_calls", '{ $.errorCode = "UnauthorizedOperation" }'),
        ("unauthorized_calls", '{ $.errorCode = "AccessDenied" }'),
        (
            "console_without_mfa",
            '{ $.eventName = "ConsoleLogin" && $.additionalEventData.MFAUsed = "No" }',
        ),
    ],
)
def test_extended_families_require_complete_chain(tmp_path, language, family, pattern):
    for enabled, actions, covered in (
        (True, [OWN_TOPIC], True),
        (False, [OWN_TOPIC], False),
        (True, [], False),
    ):
        entries = [
            filters([metric_filter("synthetic", pattern, "Synthetic")]),
            alarms([alarm("synthetic", "Synthetic", actions, enabled=enabled)]),
            topics([topic(OWN_TOPIC, confirmed=1)]),
        ]
        directory, _, read = review(
            tmp_path / f"{family}-{enabled}-{bool(actions)}", language, entries
        )
        text = text_of(read, resource_type=family)
        label = engine_text(f"alert.family.{family}", language)
        assert label in text
        assert (
            engine_text(
                "alert.row.action",
                language,
                family=label,
                region=EAST,
                action=engine_text(
                    "alert.action.topic" if enabled and actions else "alert.action.none", language
                ),
                covered=engine_text("alert.yes" if covered else "alert.no", language),
            )
            in text
        )


def proposals(directory, item_id):
    return [
        entry.proposal
        for entry in read_logbook(directory).findings().values()
        if entry.proposal.item_id == item_id
    ]


def text_of(read, **kwargs):
    return "\n".join(pages(read, **kwargs))


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_8_page_one_summarizes_chains_and_each_family_is_labelled(tmp_path, language):
    es = language == "es"
    _, _, read = review(tmp_path, language, healthy(), item="9.8")
    first, *rest = pages(read)
    assert ("Página 1 de" if es else "Page 1 of") in first
    text = "\n".join([first, *rest])
    for family in ("access", "identity", "log_tampering", "keys", "data", "network"):
        assert engine_text(f"alert.family.{family}", language) in text
    assert f"{engine_text('alert.count.confirmed', language)}=1" in text
    assert PRIVATE_EMAIL not in text and PRIVATE_IP not in text and "999999999999" not in text


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_8_filter_counts_only_when_pattern_names_a_family_event(tmp_path, language):
    entries = [
        filters([metric_filter("other", PATTERN_OTHER, "Tamper")]),
        alarms([alarm("tamper-alarm", "Tamper", [OWN_TOPIC])]),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    directory, _, read = review(tmp_path, language, entries, item="9.8")
    missing = engine_text(
        "alert.proposal.missing",
        language,
        target=engine_text("alert.target.logging_changes", language),
    )
    assert missing in [p.description for p in proposals(directory, "9.8")]
    confirmed = engine_text("alert.count.confirmed", language)
    assert f"{confirmed}=1" not in text_of(read, resource_type="log_tampering")


def test_9_8_inactive_alarm_or_alarm_without_action_does_not_cover_a_family(tmp_path):
    inactive = [
        filters([metric_filter("tamper", PATTERN_TAMPER, "Tamper")]),
        alarms([alarm("tamper-alarm", "Tamper", [OWN_TOPIC], enabled=False)]),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    no_action = [
        filters([metric_filter("tamper", PATTERN_TAMPER, "Tamper")]),
        alarms([alarm("tamper-alarm", "Tamper", [])]),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    for index, entries in enumerate((inactive, no_action)):
        directory, _, read = review(tmp_path / str(index), "en", entries, item="9.8")
        read()
        missing = engine_text(
            "alert.proposal.missing", "en", target=engine_text("alert.target.logging_changes", "en")
        )
        assert missing in [p.description for p in proposals(directory, "9.8")]


@pytest.mark.parametrize("language", ["en", "es"])
def test_missing_root_alarm_and_missing_log_tampering_alarm_are_medium_proposals(
    tmp_path, language
):
    entries = [
        filters([metric_filter("login", PATTERN_LOGIN, "Login")]),
        alarms([alarm("login-alarm", "Login", [OWN_TOPIC])]),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    directory, _, read = review(tmp_path, language, entries, item="9.8")
    read()
    found = proposals(directory, "9.8")
    assert len(found) == 2
    assert {p.severity for p in found} == {"medium"}
    assert all(p.category == "alert_chain_gap" for p in found)


def test_alarm_linked_to_unconfirmed_topic_is_a_medium_proposal(tmp_path):
    entries = [
        *healthy()[:2],
        topics([topic(OWN_TOPIC, pending=1), topic(EMPTY_TOPIC)]),
    ]
    directory, _, read = review(tmp_path, "en", entries, item="9.8")
    read()
    found = proposals(directory, "9.8")
    assert len(found) == 2
    assert {p.severity for p in found} == {"medium"}


def test_healthy_account_has_no_alert_chain_proposal(tmp_path):
    directory, _, read = review(tmp_path, "en", healthy(), item="9.8")
    read()
    assert proposals(directory, "9.8") == []


def test_failed_filter_evidence_is_a_declared_limit_never_a_proposal(tmp_path):
    entries = [filters([], status="access_denied"), *healthy()[1:]]
    directory, _, read = review(tmp_path, "en", entries, item="9.8")
    text = text_of(read)
    assert "cloudwatch/metric_filters: access denied" in text
    assert proposals(directory, "9.8") == []


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_9_shows_topics_without_confirmed_subscription_and_single_destinations(
    tmp_path, language
):
    entries = [
        *healthy()[:2],
        topics(
            [topic(OWN_TOPIC, confirmed=1), topic(PENDING_TOPIC, pending=1), topic(EMPTY_TOPIC)]
        ),
    ]
    _, _, read = review(tmp_path, language, entries, item="9.9")
    text = text_of(read, detail=True)
    assert "pending-only" in text and "nobody-listens" in text
    confirmed, pending = (
        engine_text(f"alert.count.{k}", language) for k in ("confirmed", "pending")
    )
    assert f"{confirmed}=0" in text and f"{pending}=1" in text
    assert engine_text("alert.topic.single", language) in text
    assert engine_text("alert.topic.none", language) in text


def test_9_9_foreign_topic_is_outside_the_inventory_and_never_named(tmp_path):
    entries = [
        filters([metric_filter("tamper", PATTERN_TAMPER, "Tamper")]),
        alarms([alarm("tamper-alarm", "Tamper", [FOREIGN_TOPIC])]),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    _, _, read = review(tmp_path, "en", entries, item="9.9")
    text = text_of(read)
    assert "outside the inventory" in text
    assert "partner-topic" not in text and "999999999999" not in text


SUB_TOKEN = "TOKEN-marker-5e2d"
SUB_MARKER = "subscription-marker-19"
SMS_NUMBER = "+1-555-010-1234"
WEB_URL = f"https://user:pw@hooks.example.org:8443/services/{SUB_TOKEN}?token={SUB_TOKEN}"
OWN_LAMBDA = f"arn:aws:lambda:{EAST}:{ACCOUNT}:function:security-handler"


def collected_subscriptions(rows):
    """The real collector run over a stubbed SNS listing: the saved evidence entry."""
    client = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub").client(
        "sns", region_name=EAST
    )
    stub = Stubber(client)
    stub.add_response("list_topics", {"Topics": [{"TopicArn": OWN_TOPIC}]}, {})
    stub.add_response(
        "list_subscriptions_by_topic", {"Subscriptions": rows}, {"TopicArn": OWN_TOPIC}
    )
    context = CollectionContext(
        session=FixedSession({("sns", EAST): client}),
        account_id=ACCOUNT,
        regions=(EAST,),
        clock=lambda: NOW,
    )
    with stub:
        (found,) = TopicSubscriptionsCollector().collect(context)
    return found


@pytest.mark.parametrize("language", ["en", "es"])
def test_destinations_are_shown_per_protocol_and_raw_endpoints_never_are(tmp_path, language):
    subscriptions = collected_subscriptions(
        [
            subscription(f"{OWN_TOPIC}:{SUB_MARKER}", "email", "alerts@example.com"),
            subscription("PendingConfirmation", "sms", SMS_NUMBER),
            subscription(f"{OWN_TOPIC}:2", "https", WEB_URL),
            subscription(f"{OWN_TOPIC}:3", "lambda", OWN_LAMBDA),
        ]
    )
    entries = [*healthy()[:2], subscriptions]
    for item in ("9.8", "9.9", "9.12"):
        _, _, read = review(tmp_path / f"{language}{item}", language, entries, item=item)
        text = text_of(read)
        if item in ("9.8", "9.9"):
            # The address itself is masked by the response privacy layer; only its mask shows.
            assert "alerts@example.com" not in text, item
            assert "<email>" in text, item
            for shown in ("***1234", "hooks.example.org"):
                assert shown in text, (item, shown)
            assert OWN_LAMBDA not in text, item
            assert OWN_LAMBDA in text_of(read, detail=True), item
        for private in (
            SUB_TOKEN,
            SUB_MARKER,
            SMS_NUMBER,
            "0101234",
            "/services",
            "?token",
            "user:pw",
            "pw@",
            "https://",
            "PendingConfirmation",
        ):
            assert private not in text, (item, private)


def test_9_12_is_a_lead_only_and_never_a_finding(tmp_path):
    entries = [
        filters([]),
        alarms([]),
        topics([]),
    ]
    directory, _, read = review(tmp_path, "en", entries, item="9.12")
    text = text_of(read)
    assert engine_text("alert.lead.summary", "en") in text
    assert proposals(directory, "9.12") == []


def test_resource_type_filters_are_exact_and_checked(tmp_path):
    _, _, read = review(tmp_path, "en", healthy(), item="9.8")
    assert "Page 1 of" in read(resource_type="log_tampering")
    assert engine_text("alert.resource_type.invalid", "en")[:20] in read(resource_type="x")
    assert engine_text("alert.filters_only", "en")[:20] in read(topic="x")
    _, _, nine_nine = review(tmp_path / "99", "en", healthy(), item="9.9")
    assert engine_text("alert.resource_type.invalid", "en")[:20] in nine_nine(resource_type="topic")


def test_9_8_9_9_9_12_have_catalog_items_with_spanish_titles_and_no_inspector_or_macie():
    items = {item.id: item for item in get_phase("phase-9").items}
    for item_id in ("9.8", "9.9", "9.12"):
        assert item_id in items
        assert get_item_title(item_id, "es")
        keys = {reference.key for reference in items[item_id].evidence}
        assert not [key for key in keys if key.startswith(("inspector2/", "macie2/"))]


# Review 10 findings 2, 3, 4, 5 and 8: outside actions, negations, CloudTrail events,
# math and dimensioned alarms, and Spanish grammar.
NON_SNS = "arn:aws:automate:us-east-1:ec2:reboot"
PATTERN_NEG_TAMPER = '{ ($.eventName != "DeleteDetector") }'
PATTERN_NEG_ROOT = '{ $.userIdentity.type != "Root" }'
PATTERN_STREAM = '{ ($.eventName = "DeleteLogStream") }'


def negated_entries():
    return [
        filters(
            [
                metric_filter("neg-tamper", PATTERN_NEG_TAMPER, "NegTamper"),
                metric_filter("neg-root", PATTERN_NEG_ROOT, "NegRoot"),
            ]
        ),
        alarms(
            [
                alarm("neg-tamper-alarm", "NegTamper", [OWN_TOPIC]),
                alarm("neg-root-alarm", "NegRoot", [OWN_TOPIC]),
            ]
        ),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]


def test_negated_event_name_is_neither_coverage_nor_a_family_match(tmp_path):
    directory, _, read = review(tmp_path, "en", negated_entries(), item="9.8")
    text = text_of(read)
    assert engine_text("alert.limits.negated", "en")[:25] in text
    found = [p.description for p in proposals(directory, "9.8")]
    for target in ("root_use", "logging_changes"):
        missing = engine_text(
            "alert.proposal.missing", "en", target=engine_text(f"alert.target.{target}", "en")
        )
        assert missing in found


def test_logging_changes_need_a_cloudtrail_event_not_any_tamper_event(tmp_path):
    entries = [
        filters(
            [
                metric_filter("root", PATTERN_ROOT, "Root"),
                metric_filter("stream", PATTERN_STREAM, "Stream"),
            ]
        ),
        alarms(
            [alarm("root-alarm", "Root", [OWN_TOPIC]), alarm("stream-alarm", "Stream", [OWN_TOPIC])]
        ),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    directory, _, read = review(tmp_path, "en", entries, item="9.8")
    read()
    missing = engine_text(
        "alert.proposal.missing", "en", target=engine_text("alert.target.logging_changes", "en")
    )
    assert [p.description for p in proposals(directory, "9.8")] == [missing]


@pytest.mark.parametrize("language", ["en", "es"])
def test_foreign_sns_topic_is_declared_and_never_proposed(tmp_path, language):
    action, label = FOREIGN_TOPIC, "action.outside"
    entries = [
        filters(
            [
                metric_filter("tamper", PATTERN_TAMPER, "Tamper"),
                metric_filter("root", PATTERN_ROOT, "Root"),
            ]
        ),
        alarms(
            [alarm("tamper-alarm", "Tamper", [OWN_TOPIC]), alarm("root-alarm", "Root", [action])]
        ),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    directory, _, read = review(tmp_path, language, entries, item="9.8")
    text = text_of(read)
    assert engine_text(f"alert.{label}", language) in text
    assert engine_text("alert.limits.unverified", language)[:25] in text
    read()
    assert proposals(directory, "9.8") == []


def test_non_sns_action_is_no_notification_and_gets_a_missing_proposal(tmp_path):
    entries = [
        filters(
            [
                metric_filter("tamper", PATTERN_TAMPER, "Tamper"),
                metric_filter("root", PATTERN_ROOT, "Root"),
            ]
        ),
        alarms(
            [alarm("tamper-alarm", "Tamper", [OWN_TOPIC]), alarm("root-alarm", "Root", [NON_SNS])]
        ),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    directory, _, read = review(tmp_path, "en", entries, item="9.8")
    assert engine_text("alert.action.non_sns", "en") in text_of(read)
    read()
    missing = engine_text(
        "alert.proposal.missing", "en", target=engine_text("alert.target.root_use", "en")
    )
    assert [p.description for p in proposals(directory, "9.8")] == [missing]


def test_own_unconfirmed_topic_with_a_non_topic_extra_action_is_still_proposed(tmp_path):
    entries = [
        filters(
            [
                metric_filter("tamper", PATTERN_TAMPER, "Tamper"),
                metric_filter("root", PATTERN_ROOT, "Root"),
            ]
        ),
        alarms(
            [
                alarm("tamper-alarm", "Tamper", [OWN_TOPIC]),
                alarm("root-alarm", "Root", [EMPTY_TOPIC, NON_SNS]),
            ]
        ),
        topics([topic(OWN_TOPIC, confirmed=1), topic(EMPTY_TOPIC)]),
    ]
    directory, _, read = review(tmp_path, "en", entries, item="9.8")
    read()
    unconfirmed = engine_text(
        "alert.proposal.unconfirmed", "en", target=engine_text("alert.target.root_use", "en")
    )
    assert [p.description for p in proposals(directory, "9.8")] == [unconfirmed]


def test_math_alarm_is_a_declared_limit_not_a_missing_chain(tmp_path):
    math_alarm = {
        "AlarmName": "math-alarm",
        "ActionsEnabled": True,
        "AlarmActions": [OWN_TOPIC],
        "Metrics": [{"Id": "e1", "Expression": "m1 * 2", "ReturnData": True}],
    }
    entries = [
        filters(
            [
                metric_filter("tamper", PATTERN_TAMPER, "Tamper"),
                metric_filter("root", PATTERN_ROOT, "Root"),
            ]
        ),
        alarms([math_alarm, alarm("tamper-alarm", "Tamper", [OWN_TOPIC])]),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    directory, _, read = review(tmp_path, "en", entries, item="9.8")
    assert engine_text("alert.alarm.unverified", "en") in text_of(read)
    read()
    assert proposals(directory, "9.8") == []


def test_dimensioned_alarm_on_the_filter_metric_is_a_declared_limit(tmp_path):
    dimensioned = {
        **alarm("root-alarm", "Root", [OWN_TOPIC]),
        "Dimensions": [{"Name": "Account", "Value": "111111111111"}],
    }
    entries = [
        filters([metric_filter("root", PATTERN_ROOT, "Root")]),
        alarms([dimensioned]),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    directory, _, read = review(tmp_path, "en", entries, item="9.8")
    assert engine_text("alert.alarm.unverified", "en") in text_of(read)
    read()
    root_missing = engine_text(
        "alert.proposal.missing", "en", target=engine_text("alert.target.root_use", "en")
    )
    assert root_missing not in [p.description for p in proposals(directory, "9.8")]


@pytest.mark.parametrize("language", ["en", "es"])
def test_unconfirmed_proposal_reads_correctly_in_spanish(language):
    text = engine_text("alert.proposal.unconfirmed", language, target="X")
    if language == "es":
        assert "alarmas de X notifican" not in text
        assert "no notifican a ningún tema con suscripción confirmada" in text
    else:
        assert "notify no topic with a confirmed subscription" in text
