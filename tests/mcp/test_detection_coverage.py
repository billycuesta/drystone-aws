"""Items 9.6 and 9.7 through the in-memory MCP client over saved synthetic evidence.

Only counts, closed enumerations and declared limits may reach output. The privacy
fixture (an email, a foreign bucket name and an IP inside a simulated detection
finding) must never reach output, in English or Spanish.
"""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.project.store import create_project
from tests.mcp.test_data_store_inventory import EAST, WEST, regions, saved
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot
from tests.mcp.test_workload_inventory import pages

GUARD = "guardduty/detectors"
GUARD_STATS = "guardduty/finding_statistics"
HUB = "securityhub/hub"
FINDINGS = "securityhub/finding_summary"
RECORDERS = "config/recorders"
DELIVERY = "config/delivery_channels"
AGGREGATORS = "config/aggregators"
RULES = "config/rule_compliance"
EC2 = "inventory/ec2_instances"
ACTIONS = {
    GUARD: ("guardduty:ListDetectors", "guardduty:GetDetector"),
    GUARD_STATS: (
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "guardduty:GetFindingsStatistics",
    ),
    HUB: ("securityhub:DescribeHub", "securityhub:GetEnabledStandards"),
    FINDINGS: ("securityhub:GetFindings",),
    RECORDERS: (
        "config:DescribeConfigurationRecorders",
        "config:DescribeConfigurationRecorderStatus",
    ),
    DELIVERY: ("config:DescribeDeliveryChannels", "config:DescribeDeliveryChannelStatus"),
    AGGREGATORS: ("config:DescribeConfigurationAggregators",),
    RULES: ("config:DescribeComplianceByConfigRule",),
    EC2: ("ec2:DescribeInstances",),
}
PRIVATE_EMAIL = "alice.private@example.com"
PRIVATE_BUCKET = "foreign-customer-bucket-do-not-show"
PRIVATE_IP = "203.0.113.77"
PRIVATE = f"{PRIVATE_EMAIL} {PRIVATE_BUCKET} {PRIVATE_IP}"


def entry(key, data, *, region=EAST, status="collected"):
    return saved(key, region, data, ACTIONS[key][0], status).model_copy(
        update={
            "api_calls": ACTIONS[key],
            "error_message": PRIVATE if status != "collected" else None,
        }
    )


def detectors(state="ENABLED", region=EAST):
    rows = (
        []
        if state is None
        else [
            {
                "DetectorId": "d1",
                "Status": state,
                "Features": [
                    {"Name": "S3_DATA_EVENTS", "Status": "ENABLED"},
                    {"Name": "EKS_AUDIT_LOGS", "Status": "DISABLED"},
                ],
            }
        ]
    )
    return entry(GUARD, {"detectors": rows}, region=region)


def guard_stats(region=EAST, high=2):
    return entry(
        GUARD_STATS,
        {"enabled_detectors": 1, "by_severity": [{"Severity": "HIGH", "Count": high}]},
        region=region,
    )


def hub(enabled=True, region=EAST):
    body = {
        "hub": {"HubArn": "arn:aws:securityhub:example"} if enabled else None,
        "enabled_standards": [{"StandardsStatus": "READY"}, {"StandardsStatus": "READY"}]
        if enabled
        else [],
    }
    return entry(HUB, body, region=region)


def findings(region=EAST, *, status="collected", rows=None):
    if status != "collected":
        return entry(FINDINGS, None, region=region, status=status)
    return entry(
        FINDINGS,
        {
            "rows": rows
            if rows is not None
            else [
                {"Severity": "HIGH", "Workflow": "NEW", "Type": "TTPs", "Age": "0-7d", "Count": 2},
                {
                    "Severity": "LOW",
                    "Workflow": "RESOLVED",
                    "Type": "Other",
                    "Age": "over-90d",
                    "Count": 1,
                },
            ]
        },
        region=region,
    )


def recorder(on=True, region=EAST):
    body = (
        {
            "recorders": [{"name": "default"}],
            "recorder_status": [{"name": "default", "recording": on}],
        }
        if on is not None
        else {"recorders": [], "recorder_status": []}
    )
    return entry(RECORDERS, body, region=region)


def delivery(region=EAST):
    return entry(
        DELIVERY, {"channels": [{"HasBucket": True, "LastStatus": "SUCCESS"}]}, region=region
    )


def aggregators(region=EAST):
    return entry(AGGREGATORS, {"aggregators": []}, region=region)


def rules(region=EAST):
    body = {
        "by_type": [
            {"ComplianceType": "COMPLIANT", "Count": 3},
            {"ComplianceType": "NON_COMPLIANT", "Count": 1},
        ]
    }
    return entry(RULES, body, region=region)


def instances(count, region=EAST):
    return saved(EC2, region, {"count": count, "resources": []}, ACTIONS[EC2][0])


def review(tmp_path, language, entries, *, enabled=(EAST,), item="9.6"):
    project = make_project(account_id="000000000000", language=language, regions=(EAST,))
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


def healthy(region=EAST):
    return [
        detectors(region=region),
        guard_stats(region=region),
        hub(region=region),
        findings(region=region),
        recorder(region=region),
        delivery(region=region),
        aggregators(region=region),
        rules(region=region),
    ]


def full_account(tmp_path, language, item="9.6", **overrides):
    entries = [*healthy(), instances(2)]
    entries = [e for e in entries if e.key not in overrides]
    entries.extend(overrides.values())
    return review(tmp_path, language, entries, enabled=(EAST, WEST), item=item)


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_6_pages_show_each_service_per_region_and_limits_on_page_one(tmp_path, language):
    es = language == "es"
    _, _, read = full_account(tmp_path, language, "9.6")
    first, *rest = pages(read)
    assert ("Página 1 de" if es else "Page 1 of") in first
    assert "GuardDuty" in first and "Security Hub" in first and "Config" in first
    everything = "\n".join([first, *rest])
    assert EAST in everything
    assert PRIVATE_EMAIL not in everything and PRIVATE_BUCKET not in everything
    assert PRIVATE_IP not in everything


@pytest.mark.parametrize("language", ["en", "es"])
def test_9_7_open_findings_are_aggregates_and_rules_are_counts(tmp_path, language):
    es = language == "es"
    _, _, read = full_account(tmp_path, language, "9.7")
    text = "\n".join(pages(read))
    if es:
        assert "abiertos por gravedad: HIGH=2" in text
        assert "activos por edad: 0-7d=2, over-90d=1" in text
    else:
        assert "open by severity: HIGH=2" in text
        assert "active by age: 0-7d=2, over-90d=1" in text
    assert "COMPLIANT=3, NON_COMPLIANT=1" in text
    assert PRIVATE_EMAIL not in text and PRIVATE_BUCKET not in text and PRIVATE_IP not in text


def test_9_6_medium_proposal_when_a_service_is_off_where_resources_exist(tmp_path):
    entries = [e for e in healthy(EAST) if e.key != GUARD]
    entries.append(detectors(None, region=EAST))
    entries.append(instances(2, region=EAST))
    entries.append(detectors(None, region=WEST))
    entries.append(instances(0, region=WEST))
    directory, _, read = review(
        tmp_path, "en", [*entries, *healthy(WEST)[1:]], enabled=(EAST, WEST)
    )
    read()
    proposals = [
        entry.proposal
        for entry in read_logbook(directory).findings().values()
        if entry.proposal.item_id == "9.6"
    ]
    assert len(proposals) == 1
    assert proposals[0].severity == "medium"
    assert EAST in proposals[0].description


def test_9_6_declares_failed_evidence_as_a_limit_not_as_clean(tmp_path):
    entries = [*healthy(), instances(1)]
    entries = [hub(region=EAST) if e.key == HUB else e for e in entries]
    entries = [entry(HUB, None, status="access_denied") if e.key == HUB else e for e in entries]
    _, _, read = review(tmp_path, "en", entries, enabled=(EAST,))
    text = "\n".join(pages(read))
    assert "securityhub/hub: access denied" in text
    assert "Security Hub | " + EAST + " | enabled" not in text


def test_privacy_fixture_never_reaches_output_in_either_language(tmp_path):
    leaking = findings(
        status="error",
    ).model_copy(update={"error_message": PRIVATE})
    for language in ("en", "es"):
        _, _, read = full_account(tmp_path / language, language, "9.7", **{FINDINGS: leaking})
        for item_read in (read,):
            text = "\n".join(pages(item_read))
            assert (
                PRIVATE_EMAIL not in text and PRIVATE_BUCKET not in text and PRIVATE_IP not in text
            )


def test_9_6_and_9_7_do_not_repeat_inspector_or_macie():
    keys = {
        reference.key
        for item in get_phase("phase-9").items
        if item.id in ("9.6", "9.7")
        for reference in item.evidence
    }
    assert not [key for key in keys if key.startswith(("inspector2/", "macie2/"))]


def test_unknown_workflow_status_counts_as_open_never_hidden(tmp_path):
    rows = [{"Severity": "HIGH", "Workflow": "UNKNOWN", "Type": "TTPs", "Age": "0-7d", "Count": 1}]
    _, _, read = full_account(tmp_path, "en", "9.7", **{FINDINGS: findings(rows=rows)})
    assert "open by severity: HIGH=1" in "\n".join(pages(read))
