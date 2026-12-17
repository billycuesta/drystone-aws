"""Read retention through the saved-project MCP interface in both languages."""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_backups_and_recovery import (
    BUCKET,
    BUCKET_SETTINGS,
    CLUSTER_SETTINGS,
    DB,
    EAST,
    INSTANCE_SETTINGS,
    QUEUE,
    QUEUE_SETTINGS,
    TABLE,
    TABLE_SETTINGS,
    TOPIC_SETTINGS,
    WEST,
    declare,
    listing,
    saved,
    stores,
)
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot, unalias
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.mcp.test_sensitivity_declarations import identity
from tests.mcp.test_workload_inventory import data_rows, pages

LOGS = "logs/log_group_retention"
PLANS = "backup/plans"
CLUSTER = "example-retention-cluster"
TOPIC = "arn:aws:sns:us-east-1:123456789012:example-retention.fifo"
PLAN = "abcd1234-1234-1234-1234-123456789012"
PRIVATE = "synthetic-private-rule-name"


def start(tmp_path, language, rows, inventoried=None):
    project = make_project(language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    stock = save_full_snapshot(
        directory,
        project,
        stores() if inventoried is None else inventoried,
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    snapshot = save_full_snapshot(directory, project, rows, inventory_snapshot=stock)
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **kwargs):
        return unalias(call_server_tool(server, name, **kwargs))

    tool("phase_start", phase_id=7)

    def read(**kwargs):
        return tool("phase_facts", detail=True, item_id="7.10", **kwargs)

    return directory, snapshot, stock, tool, read


def log_groups(*rows):
    return saved(LOGS, EAST, list(rows), "logs:DescribeLogGroups")


def bucket(*rules):
    return saved(
        BUCKET_SETTINGS,
        "global",
        [{"Bucket": BUCKET, "Region": EAST, "Lifecycle": list(rules)}],
        "s3:GetLifecycleConfiguration",
    )


def table(status):
    return saved(
        TABLE_SETTINGS,
        EAST,
        [{"TableName": TABLE, "TTL": {"Status": status}}],
        "dynamodb:DescribeTimeToLive",
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_10_shows_saved_lifecycle_ttl_retention_and_application_limits(tmp_path, language):
    es = language == "es"
    inventoried = [
        *stores(),
        saved(
            "inventory/rds_clusters",
            EAST,
            listing(CLUSTER, field="DBClusterIdentifier"),
            "rds:DescribeDBClusters",
        ),
        saved("inventory/sns_topics", EAST, listing(TOPIC, field="TopicArn"), "sns:ListTopics"),
    ]
    captures = [
        bucket(
            {"Status": "Enabled", "Scope": "filtered", "ExpiryDays": 90, "ID": PRIVATE},
            {"Status": "Enabled", "Scope": "whole_bucket", "NoncurrentDays": 14},
            {"Status": "Disabled", "Scope": "whole_bucket", "ExpiryDate": "2031-01-01"},
        ),
        table("ENABLED"),
        saved(
            QUEUE_SETTINGS,
            EAST,
            [{"QueueUrl": QUEUE, "RetentionSeconds": 345600}],
            "sqs:GetQueueAttributes",
        ),
        saved(
            TOPIC_SETTINGS,
            EAST,
            [
                {
                    "TopicArn": TOPIC,
                    "FifoTopic": True,
                    "ArchiveEnabled": True,
                    "ArchiveRetentionDays": 10,
                }
            ],
            "sns:GetTopicAttributes",
        ),
        saved(
            INSTANCE_SETTINGS,
            EAST,
            [
                {
                    "DBInstanceIdentifier": DB,
                    "DBClusterIdentifier": CLUSTER,
                    "BackupRetentionPeriod": 11,
                }
            ],
            "rds:DescribeDBInstances",
        ),
        saved(
            CLUSTER_SETTINGS,
            EAST,
            [{"DBClusterIdentifier": CLUSTER, "BackupRetentionPeriod": 7}],
            "rds:DescribeDBClusters",
        ),
        saved(
            PLANS,
            EAST,
            [
                {
                    "BackupPlanId": PLAN,
                    "Rules": [
                        {
                            "RuleName": PRIVATE,
                            "Lifecycle": {"DeleteAfterDays": 60},
                            "CopyActions": [{"Lifecycle": {"DeleteAfterDays": -1}}],
                        }
                    ],
                }
            ],
            "backup:GetBackupPlan",
        ),
        log_groups(
            {"LogGroupName": "/example/forever", "NeverExpires": True, "Description": PRIVATE},
            {"LogGroupName": "/example/finite", "RetentionDays": 30},
        ),
    ]
    directory, snapshot, stock, tool, read = start(tmp_path, language, captures, inventoried)
    first, *details = pages(read)
    body = "\n".join(details)
    assert ("Filas de retención: 11" if es else "Retention rows: 11") in first
    assert ("Pregunte al cliente" if es else "Ask the client") in first
    assert ("Filtros" if es else "Filters") in first
    assert "phase_facts" in tool("phase_status", phase_id=7).split("7.10 |", 1)[1]
    assert ("90 días" if es else "90 days") in body
    assert ("14 días" if es else "14 days") in body
    assert ("Filtrada" if es else "Filtered") in body and "2031-01-01" in body
    assert PRIVATE not in first + body
    for kind, token, key in (
        ("s3_bucket", BUCKET, BUCKET_SETTINGS),
        ("dynamodb_table", "TTL", TABLE_SETTINGS),
        ("sqs_queue", "345600", QUEUE_SETTINGS),
        ("sns_topic", "10", TOPIC_SETTINGS),
        ("rds_instance", "7", CLUSTER_SETTINGS),
        ("rds_cluster", "7", CLUSTER_SETTINGS),
        ("log_group", "No caduca" if es else "Never expires", LOGS),
        ("backup_plan", PLAN, PLANS),
    ):
        assert any(
            token in line and f"{snapshot}/{key}@" in line for line in data_rows(body, kind)
        ), kind
    assert f"{stock}/inventory/s3_buckets@global]]" in body
    assert ("No caduca" if es else "Never expires") in body
    assert ("30 días" if es else "30 days") in body
    assert any(
        ("60 días" if es else "60 days") in line and f"{snapshot}/{PLANS}@" in line
        for line in data_rows(body, "Regla de copia de seguridad 1" if es else "Backup rule 1")
    )
    assert ("7 días" if es else "7 days") in data_rows(body, "rds_instance")[0]
    assert ("11 días" if es else "11 days") not in data_rows(body, "rds_instance")[0]
    assert not read_logbook(directory).findings()
    only = "\n".join(
        pages(read, region=EAST, resource_type="log_group", resources=["/example/finite"])[1:]
    )
    (row,) = data_rows(only, "log_group")
    assert ("30 días" if es else "30 days") in row
    assert "/example/finite" not in row  # Path-shaped names remain behind the privacy gate.
    log_ref = row.split(" | ")[2]
    assert log_ref.startswith("log-ref-")
    by_ref = "\n".join(pages(read, resources=[log_ref])[1:])
    assert data_rows(by_ref, "log_group") == [row]
    for filters in ({"resources": ["/example"]}, {"region": WEST}, {"resource_type": "log"}):
        assert not data_rows("\n".join(pages(read, **filters)[1:]), "log_group")
    assert ("fuera de rango" if es else "out of range") in read(page=99).lower()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("state", ["yes", "no", "unresolved", "legacy"])
def test_7_10_only_exact_typed_yes_can_propose_low(tmp_path, language, state):
    es = language == "es"
    directory, snapshot, _, _, read = start(tmp_path, language, [bucket(), table("DISABLED")])
    declare(directory, language, identity("dynamodb_table", WEST, TABLE), "yes", index="west")
    _archive(directory, text=f"Auditor: Sensitive, {TABLE}")
    extract_pending(
        directory,
        _backend(
            {
                "kind": "note",
                "phase_id": "phase-7",
                "item_id": "7.10",
                "basis": "auditor_declaration",
                "text": f"Sensitive, {TABLE}",
            }
        ),
    )
    if state != "legacy":
        declare(directory, language, identity("dynamodb_table", EAST, TABLE), state)
    first = read(resources=[TABLE])
    assert (
        ("Hallazgos propuestos" if es else "Proposed findings") in first
        if state == "yes"
        else ("Sin hallazgos" if es else "No findings") in first
    )
    read(resources=[TABLE])
    findings = read_logbook(directory).findings()
    assert len(findings) == int(state == "yes")
    if findings:
        (finding,) = (state.proposal for state in findings.values())
        assert (finding.item_id, finding.severity, finding.category) == (
            "7.10",
            "low",
            "sensitive_store_retention_gap",
        )
        assert any(c.snapshot == snapshot and c.key == TABLE_SETTINGS for c in finding.citations)
        assert "provisional" in first and TABLE in finding.description
        assert ("sin caducidad" if es else "without configured expiry") in finding.title.lower()
    declare(directory, language, identity("s3_bucket", EAST, BUCKET), "yes", index="bucket")
    read(resource_type="s3_bucket")
    assert len(read_logbook(directory).findings()) == 1 + int(state == "yes")


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_10_old_missing_partial_and_failed_evidence_are_limits_on_page_one(tmp_path, language):
    es = language == "es"
    rows = [
        bucket({"Status": "Enabled", "Scope": "whole_bucket", "ExpiryDays": "90"}),
        table("UNRECOGNIZED"),
        saved(LOGS, EAST, None, "logs:DescribeLogGroups", "access_denied"),
    ]
    directory, snapshot, _, _, read = start(tmp_path, language, rows)
    declare(directory, language, identity("dynamodb_table", EAST, TABLE), "yes")
    declare(directory, language, identity("s3_bucket", EAST, BUCKET), "yes", index="bucket")
    first, *details = pages(read)
    assert all(
        key in first for key in (LOGS, BUCKET_SETTINGS, TABLE_SETTINGS, QUEUE_SETTINGS, PLANS)
    )
    assert ("Acceso denegado" if es else "Access denied") in first
    assert ("Parcial" if es else "Partial") in first
    assert ("Sin recopilar" if es else "Not collected") in first
    assert f"{snapshot}/{LOGS}@{EAST}]]" in "\n".join(details)
    assert not read_logbook(directory).findings()
    _, _, _, _, old = start(tmp_path / "old", language, [])
    assert LOGS in old() and ("Sin recopilar" if es else "Not collected") in old()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_10_verified_absence_needs_complete_inventory_and_log_listing(tmp_path, language):
    es = language == "es"
    stock = [
        stores()[0],
        *[
            saved(row.key, row.region, {"count": 0, "resources": []}, row.api_calls[0])
            for row in stores()[1:]
        ],
        saved(
            "inventory/rds_clusters",
            EAST,
            listing(field="DBClusterIdentifier"),
            "rds:DescribeDBClusters",
        ),
        saved("inventory/sns_topics", EAST, listing(field="TopicArn"), "sns:ListTopics"),
    ]
    marker = "ausencia verificada" if es else "verified account-wide absence"
    for case, rows, inventory, applicable in (
        (
            "complete",
            [log_groups(), saved(PLANS, EAST, [], "backup:ListBackupPlans")],
            stock,
            False,
        ),
        ("missing", [], stock, True),
        ("inventory", [log_groups()], stock[:-1], True),
        ("drift", [log_groups(), table("DISABLED")], stock, True),
        ("logs", [log_groups({"LogGroupName": "/example/old"})], stock, True),
    ):
        _, _, _, _, read = start(tmp_path / case, language, rows, inventoried=inventory)
        assert (marker in read()) is not applicable


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "bad_queue", [None, "wrong-shape", "malformed-row", "no-list-action", "no-detail-action"]
)
def test_7_10_requires_only_a_listing_for_verified_empty_settings(tmp_path, language, bad_queue):
    es = language == "es"
    stock = [
        stores()[0],
        *[
            saved(row.key, row.region, {"count": 0, "resources": []}, row.api_calls[0])
            for row in stores()[1:]
        ],
        saved(
            "inventory/rds_clusters",
            EAST,
            listing(field="DBClusterIdentifier"),
            "rds:DescribeDBClusters",
        ),
        saved("inventory/sns_topics", EAST, listing(field="TopicArn"), "sns:ListTopics"),
    ]
    queue_data, queue_action = {
        None: ([], "sqs:ListQueues"),
        "wrong-shape": ({}, "sqs:ListQueues"),
        "malformed-row": ([{"QueueUrl": False}], "sqs:GetQueueAttributes"),
        "no-list-action": ([], "sqs:ListQueueTags"),
        "no-detail-action": ([{"QueueUrl": QUEUE}], "sqs:ListQueues"),
    }[bad_queue]
    rows = [
        log_groups(),
        saved(PLANS, EAST, [], "backup:ListBackupPlans"),
        saved(BUCKET_SETTINGS, "global", [], "s3:ListAllMyBuckets"),
        saved(QUEUE_SETTINGS, EAST, queue_data, queue_action),
        saved(TOPIC_SETTINGS, EAST, [], "sns:ListTopics"),
        saved(TABLE_SETTINGS, EAST, [], "dynamodb:ListTables"),
    ]
    _, capture, _, _, read = start(tmp_path, language, rows, inventoried=stock)
    first, *details = pages(read)
    not_applicable = "ausencia verificada" if es else "verified account-wide absence"
    malformed = "Evidencia malformada" if es else "Malformed evidence"
    assert (not_applicable in first) is (bad_queue is None)
    if bad_queue:
        limit = next(line for line in first.splitlines() if QUEUE_SETTINGS in line)
        assert malformed in limit
        assert all(key not in first for key in (TOPIC_SETTINGS, TABLE_SETTINGS, BUCKET_SETTINGS))
    else:
        assert malformed not in first
        empty = "Recopilada, sin recursos" if es else "Collected, empty"
        body = "\n".join(details)
        for key in (QUEUE_SETTINGS, TOPIC_SETTINGS, TABLE_SETTINGS):
            assert any(
                f"| {key} | {EAST} | {empty} | [[evidence:{capture}/{key}@{EAST}]]" in line
                for line in body.splitlines()
            )


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_10_details_preserve_every_cited_row(tmp_path, language):
    names = [f"example-paged-{n:03}" for n in range(75)]
    _, snapshot, _, _, read = start(
        tmp_path,
        language,
        [log_groups(*({"LogGroupName": name, "RetentionDays": 7} for name in names))],
    )
    first, *details = pages(read, resource_type="log_group")
    assert len(details) > 2 and data_rows(first, "log_group")
    rows = data_rows("\n".join(details), "log_group")
    assert [row.split(" | ")[2] for row in rows] == names
    assert all(f"{snapshot}/{LOGS}@{EAST}]]" in row for row in rows)
