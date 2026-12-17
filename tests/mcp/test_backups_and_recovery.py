"""Item 7.9 reads recovery settings per store and proposes nothing undeclared."""

from datetime import timedelta

import pytest

from drystone.collect.base import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.loader import get_item_title
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    entry,
    make_project,
    save_full_snapshot,
    unalias,
)
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.mcp.test_sensitivity_declarations import identity, question, reply
from tests.mcp.test_workload_inventory import data_rows, pages

EAST = "us-east-1"
WEST = "us-west-2"
ACCOUNT = "123456789012"
ITEM = "7.9"
BUCKET = "example-recovery-bucket"
DB = "example-pii-db"
TABLE = "example-pii-table"
QUEUE = f"https://sqs.{EAST}.amazonaws.com/{ACCOUNT}/example-pii-queue"
FS = "fs-0123456789abcdef0"
VOLUME = "vol-0123456789abcdef0"
RDS_ARN = f"arn:aws:rds:{EAST}:{ACCOUNT}:db:{DB}"
BUCKET_SETTINGS = "s3/bucket_settings"
TABLE_SETTINGS = "dynamodb/table_settings"
QUEUE_SETTINGS = "sqs/queue_settings"
TOPIC_SETTINGS = "sns/topic_settings"
INSTANCE_SETTINGS = "rds/instance_settings"
CLUSTER_SETTINGS = "rds/cluster_settings"
VOLUME_SETTINGS = "ec2/volume_settings"
FILE_SETTINGS = "efs/file_system_settings"
LOCATIONS = "s3/bucket_public_access"
PROTECTED = "backup/protected_resources"
INVENTORY = "inventory/regions"


def saved(key, region, data, action, status="collected"):
    return entry(key, region, data, status).model_copy(update={"api_calls": (action,)})


def inventory(rows):
    return {"count": len(rows), "resources": rows}


def listing(*names, field):
    return {"count": len(names), "resources": [{field: name} for name in names]}


def stores():
    return [
        saved(
            INVENTORY,
            "global",
            [{"RegionName": EAST, "OptInStatus": "opt-in-not-required"}],
            "ec2:DescribeRegions",
        ),
        saved(
            "inventory/s3_buckets",
            "global",
            listing(BUCKET, field="Name"),
            "s3:ListAllMyBuckets",
        ),
        saved(
            "inventory/rds_instances",
            EAST,
            listing(DB, field="DBInstanceIdentifier"),
            "rds:DescribeDBInstances",
        ),
        saved(
            "inventory/dynamodb_tables",
            EAST,
            listing(TABLE, field="TableName"),
            "dynamodb:ListTables",
        ),
        saved("inventory/sqs_queues", EAST, listing(QUEUE, field="QueueUrl"), "sqs:ListQueues"),
        saved(
            "inventory/efs_file_systems",
            EAST,
            listing(FS, field="FileSystemId"),
            "elasticfilesystem:DescribeFileSystems",
        ),
        saved(
            "inventory/ec2_volumes",
            EAST,
            listing(VOLUME, field="VolumeId"),
            "ec2:DescribeVolumes",
        ),
    ]


def settings():
    return [
        saved(
            BUCKET_SETTINGS,
            "global",
            [
                {
                    "Bucket": BUCKET,
                    "Region": EAST,
                    "Versioning": {"Status": "Enabled"},
                    "ObjectLock": {"Enabled": True},
                }
            ],
            "s3:GetBucketVersioning",
        ),
        saved(
            INSTANCE_SETTINGS,
            EAST,
            [
                {
                    "DBInstanceIdentifier": DB,
                    "BackupRetentionPeriod": 7,
                    "DeletionProtection": False,
                    "LatestRestorableTime": NOW.isoformat(),
                }
            ],
            "rds:DescribeDBInstances",
        ),
        saved(
            TABLE_SETTINGS,
            EAST,
            [
                {
                    "TableName": TABLE,
                    "DeletionProtectionEnabled": False,
                    "Backups": {"ContinuousStatus": "DISABLED"},
                }
            ],
            "dynamodb:DescribeContinuousBackups",
        ),
        saved(
            QUEUE_SETTINGS,
            EAST,
            [{"QueueUrl": QUEUE, "RetentionSeconds": 345600}],
            "sqs:GetQueueAttributes",
        ),
        saved(
            FILE_SETTINGS,
            EAST,
            [{"FileSystemId": FS, "BackupPolicy": {"Status": "DISABLED"}}],
            "elasticfilesystem:DescribeBackupPolicy",
        ),
        saved(VOLUME_SETTINGS, EAST, [{"VolumeId": VOLUME}], "ec2:DescribeVolumes"),
        saved(
            PROTECTED,
            EAST,
            [{"ResourceArn": RDS_ARN, "ResourceType": "RDS"}],
            "backup:ListProtectedResources",
        ),
        saved(
            LOCATIONS,
            "global",
            [{"Name": BUCKET, "Region": WEST, "RegionStatus": "collected"}],
            "s3:ListAllMyBuckets",
        ),
    ]


def failed():
    """A settings read that AWS refused in this region."""
    return [
        entry(TOPIC_SETTINGS, EAST, None, CollectionStatus.access_denied).model_copy(
            update={"api_calls": ("sns:ListTopics",)}
        ),
    ]


def all_pages(read, **filters):
    """Every page of the item, each distinct line once."""
    return dict.fromkeys(line for page in pages(read, **filters) for line in page.splitlines())


def review(
    tmp_path,
    language,
    *,
    declared=None,
    gaps=False,
    full=None,
    inventoried=None,
    regions=(EAST,),
):
    project = make_project(language=language, regions=regions)
    directory = create_project(project, base=tmp_path)
    entries = [*settings()] if full is None else list(full)
    if gaps:
        entries = [row for row in entries if row.key not in (FILE_SETTINGS, PROTECTED)]
    else:
        entries += failed()
    inventory_snapshot = save_full_snapshot(
        directory,
        project,
        stores() if inventoried is None else inventoried,
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    name = save_full_snapshot(directory, project, entries, inventory_snapshot=inventory_snapshot)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **kwargs):
        return unalias(call_server_tool(server, name, **kwargs))

    def read(**kwargs):
        return tool("phase_facts", detail=True, item_id=ITEM, **kwargs)

    tool("phase_start", phase_id=7)
    if declared:
        _archive(directory, text=f"Auditor: {declared}")
        extract_pending(
            directory,
            _backend(
                {
                    "kind": "note",
                    "phase_id": "phase-7",
                    "item_id": ITEM,
                    "basis": "auditor_declaration",
                    "text": declared,
                }
            ),
        )
    return directory, name, tool, read


def declare(directory, language, store, state, *, index="table"):
    request = question(directory, index, language, store)
    reply(
        directory,
        index,
        request,
        "Synthetic answer / respuesta sintética",
        "Synthetic source / fuente sintética",
        sensitivity={"store": store, "sensitive": state},
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_reports_recovery_status_per_store_without_findings(tmp_path, language):
    es = language == "es"
    directory, name, tool, read = review(tmp_path, language)
    body = "\n".join(all_pages(read))
    words = (
        ("Filas de recuperación", "Por tipo de almacén", "Por región", "Filtros", "Límites")
        if es
        else ("Recovery rows", "By store type", "By region", "Filters", "Limits")
    )
    assert all(word in body for word in words)
    rows = [
        line for line in body.splitlines() if line.startswith(("s3_bucket | ", "rds_instance | "))
    ]
    assert len(rows) == 2
    bucket, instance = rows
    # The bucket region is the one the saved location evidence records, not the scan region.
    assert f"s3_bucket | {WEST} | {BUCKET} | " in bucket
    assert f"rds_instance | {EAST} | {DB} | " in instance
    # Every row cites the saved evidence it was read from, by key and region.
    assert f"/{LOCATIONS}@global]]" in bucket
    assert f"/{BUCKET_SETTINGS}@global]]" in bucket
    assert f"/{INSTANCE_SETTINGS}@{EAST}]]" in instance
    assert f"/{PROTECTED}@{EAST}]]" in instance
    enabled, protected, disabled = (
        ("Habilitado", "Protegido", "Deshabilitadas")
        if es
        else ("Enabled", "Protected", "Disabled")
    )
    assert enabled in bucket and protected in bucket
    assert "Backups" in body or "Copias" in body
    assert disabled in body
    assert not read_logbook(directory).findings()
    assert read_logbook(directory).by_type("proposed_finding") == ()
    assert get_item_title(ITEM, language)


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_declared_sensitive_store_without_recovery_is_proposed(tmp_path, language):
    es = language == "es"
    statement = (
        "La tabla example-pii-table contiene datos sensibles y debe protegerse."
        if es
        else "The example-pii-table table holds sensitive data and must be protected."
    )
    directory, name, tool, read = review(tmp_path, language, declared=statement)
    declare(directory, language, identity("dynamodb_table", EAST, TABLE), "yes")
    first = read()
    assert ("Declarados sensibles" if es else "Declared sensitive") in first
    proposal = "Hallazgo propuesto" if es else "Proposed finding"
    assert proposal in first
    states = list(read_logbook(directory).findings().values())
    assert len(states) == 1
    finding = states[0].proposal
    assert (finding.severity, finding.category, finding.item_id) == (
        "medium",
        "sensitive_store_recovery_gap",
        ITEM,
    )
    assert TABLE in finding.title + finding.description
    assert any(
        citation.key == TABLE_SETTINGS and citation.snapshot == name
        for citation in finding.citations
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_undeclared_stores_show_status_rows_without_findings(tmp_path, language):
    es = language == "es"
    directory, _, tool, read = review(
        tmp_path, language, declared=f"The {BUCKET} bucket holds sensitive data."
    )
    assert not read_logbook(directory).findings()
    first = read()
    assert ("Sin hallazgos" if es else "No findings") in first


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_missing_settings_are_declared_limits_not_clean_results(tmp_path, language):
    es = language == "es"
    directory, name, tool, read = review(tmp_path, language, gaps=True)
    body = "\n".join(all_pages(read))
    assert ("Desconocido" if es else "Unknown") in body
    assert ("Límites" if es else "Limits") in body
    assert FILE_SETTINGS in body
    assert "fs-0123456789abcdef0" in body
    assert not read_logbook(directory).findings()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_filters_by_region_resource_and_type(tmp_path, language):
    _, _, tool, read = review(tmp_path, language)
    body = "\n".join(all_pages(read, region=EAST))
    rows = data_rows(body, "rds_instance")
    assert rows and not data_rows(body, "s3_bucket")
    assert not data_rows(read(region="eu-west-1"), "rds_instance")
    single = "\n".join(all_pages(read, resources=(DB,)))
    assert data_rows(single, "rds_instance") and not data_rows(single, "dynamodb_table")
    assert data_rows(read(resource_type="ebs_volume"), "ebs_volume")
    assert ("Página 1 de 2" if language == "es" else "Page 1 of 2") in read(page=1)
    assert ("fuera de rango" if language == "es" else "Page out of range") in read(page=99)


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("state", ["yes", "no", "unresolved", "none"])
def test_7_9_only_exact_affirmative_typed_answers_are_in_scope(tmp_path, language, state):
    es = language == "es"
    directory, _, _, read = review(tmp_path, language, declared=f"Sensitive: {TABLE}")
    declare(directory, language, identity("dynamodb_table", WEST, TABLE), "yes", index="west")
    declare(directory, language, identity("rds_instance", EAST, TABLE), "yes", index="other")
    if state != "none":
        declare(directory, language, identity("dynamodb_table", EAST, TABLE), state)
    selected = {"resource_type": "dynamodb_table", "region": EAST, "resources": [TABLE]}
    first = read(**selected)
    body = "\n".join(all_pages(read, **selected))
    label = "Sensibilidad declarada" if es else "Declared sensitivity"
    values = (
        ("sí", "no", "sin resolver", "sin declaración")
        if es
        else ("yes", "no", "unresolved", "none")
    )
    status = dict(zip(("yes", "no", "unresolved", "none"), values, strict=True))[state]
    assert f"{label}: {status}" in body
    assert f"{status}=1" in first
    assert "Synthetic source" not in body and "Synthetic answer" not in body
    assert "Sensitive:" not in body
    assert not data_rows(body, "rds_instance")
    assert bool(read_logbook(directory).findings()) == (state == "yes")
    read(**selected)
    assert len(read_logbook(directory).findings()) == int(state == "yes")


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_joins_named_rows_and_reports_pitr_separately_from_backups(tmp_path, language):
    es = language == "es"
    cluster = "example-aurora"
    other = "example-other-table"
    inventoried = [
        *stores(),
        saved(
            "inventory/rds_clusters",
            EAST,
            listing(cluster, field="DBClusterIdentifier"),
            "rds:DescribeDBClusters",
        ),
    ]
    full = [row for row in settings() if row.key not in (TABLE_SETTINGS, PROTECTED)] + [
        saved(
            TABLE_SETTINGS,
            EAST,
            [
                {"TableName": other, "Backups": {"ContinuousStatus": "DISABLED"}},
                {
                    "TableName": TABLE,
                    "DeletionProtectionEnabled": False,
                    "Backups": {"ContinuousStatus": "ENABLED", "PitrStatus": "DISABLED"},
                    "Description": "synthetic-client-free-text",
                },
            ],
            "dynamodb:DescribeContinuousBackups",
        ),
        saved(
            CLUSTER_SETTINGS,
            EAST,
            [
                {
                    "DBClusterIdentifier": cluster,
                    "Engine": "aurora-mysql",
                    "BacktrackWindow": 0,
                    "DeletionProtection": True,
                    "BackupRetentionPeriod": 1,
                }
            ],
            "rds:DescribeDBClusters",
        ),
        saved(
            PROTECTED,
            EAST,
            [
                {
                    "ResourceArn": f"arn:aws:ec2:{EAST}:{ACCOUNT}:volume/{VOLUME}",
                    "ResourceType": "EBS",
                },
                {"ResourceArn": f"arn:aws:s3:::{BUCKET}", "ResourceType": "S3"},
            ],
            "backup:ListProtectedResources",
        ),
        saved(
            PROTECTED,
            WEST,
            [
                {"ResourceArn": f"arn:aws:s3:::{BUCKET}", "ResourceType": "S3"},
            ],
            "backup:ListProtectedResources",
        ),
    ]
    directory, _, _, read = review(
        tmp_path, language, inventoried=inventoried, full=full, regions=(EAST, WEST)
    )
    declare(directory, language, identity("dynamodb_table", EAST, TABLE), "yes")
    body = "\n".join(all_pages(read))
    (table,) = data_rows(body, "dynamodb_table")
    (aurora,) = data_rows(body, "rds_cluster")
    (volume,) = data_rows(body, "ebs_volume")
    (bucket,) = data_rows(body, "s3_bucket")
    assert ("PITR: Deshabilitada" if es else "PITR: Disabled") in table
    assert ("No protegido" if es else "Not protected") in table
    assert ("Retroceso: Deshabilitado" if es else "Backtrack: Disabled") in aurora
    assert ("Incluido en AWS Backup" if es else "Listed in AWS Backup") in volume
    assert f"/{PROTECTED}@{WEST}]]" in bucket and f"/{PROTECTED}@{EAST}]]" not in bucket
    assert "synthetic-client-free-text" not in body and other not in body
    (finding,) = read_logbook(directory).findings().values()
    assert TABLE in finding.proposal.description


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_page_one_declares_legacy_failed_and_partial_evidence(tmp_path, language):
    es = language == "es"
    full = [row for row in settings() if row.key not in (TABLE_SETTINGS, PROTECTED)] + [
        saved(TABLE_SETTINGS, EAST, [{"TableName": TABLE}], "dynamodb:DescribeContinuousBackups")
    ]
    directory, name, _, read = review(tmp_path, language, full=full)
    declare(directory, language, identity("dynamodb_table", EAST, TABLE), "yes")
    first = read()
    assert all(key in first for key in (PROTECTED, TOPIC_SETTINGS, TABLE_SETTINGS))
    assert ("Acceso denegado" if es else "Access denied") in first
    assert ("Parcial" if es else "Partial") in first
    assert ("Sin recopilar" if es else "Not collected") in first
    assert f"{name}/{TOPIC_SETTINGS}@{EAST}]]" in "\n".join(all_pages(read))
    assert not read_logbook(directory).findings()
    assert ("Fuera de rango" if es else "Page out of range").casefold() in read(page=0).casefold()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_not_applicable_only_with_verified_empty_inventory(tmp_path, language):
    es = language == "es"
    actions = {
        "inventory/s3_buckets": "s3:ListAllMyBuckets",
        "inventory/rds_instances": "rds:DescribeDBInstances",
        "inventory/rds_clusters": "rds:DescribeDBClusters",
        "inventory/dynamodb_tables": "dynamodb:ListTables",
        "inventory/sqs_queues": "sqs:ListQueues",
        "inventory/sns_topics": "sns:ListTopics",
        "inventory/efs_file_systems": "elasticfilesystem:DescribeFileSystems",
        "inventory/ec2_volumes": "ec2:DescribeVolumes",
    }
    inventoried = [
        stores()[0],
        *[
            saved(key, "global" if key == "inventory/s3_buckets" else EAST, inventory([]), action)
            for key, action in actions.items()
        ],
    ]
    marker = "ausencia verificada" if es else "verified account-wide absence"
    _, _, _, read = review(
        tmp_path / "complete", language, full=[], inventoried=inventoried, gaps=True
    )
    assert marker in read()
    _, _, _, read = review(
        tmp_path / "partial", language, full=[], inventoried=inventoried[:-1], gaps=True
    )
    assert marker not in "\n".join(all_pages(read))
    assert "inventory/ec2_volumes" in read()

    _, _, _, read = review(
        tmp_path / "contradiction",
        language,
        full=[row for row in settings() if row.key == TABLE_SETTINGS],
        inventoried=inventoried,
        gaps=True,
    )
    first = read()
    assert marker not in first
    assert TABLE_SETTINGS in first
    assert ("Parcial" if es else "Partial") in first


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_9_detail_pages_include_every_store_with_citations(tmp_path, language):
    identifiers = [f"example-paged-table-{number:02}" for number in range(25)]
    inventoried = [row for row in stores() if row.key != "inventory/dynamodb_tables"] + [
        saved(
            "inventory/dynamodb_tables",
            EAST,
            listing(*identifiers, field="TableName"),
            "dynamodb:ListTables",
        ),
    ]
    full = [row for row in settings() if row.key != TABLE_SETTINGS] + [
        saved(
            TABLE_SETTINGS,
            EAST,
            [
                {
                    "TableName": identifier,
                    "DeletionProtectionEnabled": True,
                    "Backups": {"ContinuousStatus": "ENABLED", "PitrStatus": "ENABLED"},
                }
                for identifier in reversed(identifiers)
            ],
            "dynamodb:DescribeContinuousBackups",
        ),
    ]
    directory, snapshot, tool, read = review(tmp_path, language, full=full, inventoried=inventoried)
    script = tool("phase_status", phase_id=7)
    expected_script = (
        "Lea el elemento 7.9 con phase_facts" if language == "es" else ("Use phase_facts for 7.9")
    )
    assert expected_script in script
    first, *details = pages(read, region=EAST, resource_type="dynamodb_table")
    assert len(details) > 1 and PROTECTED in first
    rows = data_rows("\n".join(details), "dynamodb_table")
    assert [row.split(" | ")[2] for row in rows] == identifiers
    assert all(f"{snapshot}/{TABLE_SETTINGS}@{EAST}]]" in row for row in rows)
    assert all(len(page) <= 4096 for page in [first, *details])
    assert not read_logbook(directory).findings()
