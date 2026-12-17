"""Review KMS keys and recorded dependencies through phase_facts over saved captures."""

from datetime import timedelta

import pytest

from drystone.collect.aws.inventory import INVENTORY_ACTIONS, REGIONAL_TYPES
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_data_store_inventory import EAST, WEST, regions, saved
from tests.mcp.test_reading import NOW, call_server_tool, make_project, save_full_snapshot, unalias
from tests.mcp.test_workload_inventory import data_rows, pages

ACCOUNT, EXTERNAL_ACCOUNT = "000000000000", "111111111111"
KEYS, ALIASES, ROTATION = "kms/keys", "kms/aliases", "kms/key_rotation_status"
S3, TABLES, QUEUES, TOPICS = (
    "s3/bucket_settings",
    "dynamodb/table_settings",
    "sqs/queue_settings",
    "sns/topic_settings",
)
SECRETS, DETAILS = "secretsmanager/secrets", "secretsmanager/secret_details"
SETTINGS = {
    S3: "s3:ListAllMyBuckets",
    TABLES: "dynamodb:ListTables",
    QUEUES: "sqs:ListQueues",
    TOPICS: "sns:ListTopics",
    SECRETS: "secretsmanager:ListSecrets",
    DETAILS: "secretsmanager:DescribeSecret",
}


def key_id(number):
    return f"00000000-0000-4000-8000-{number:012d}"


def arn(number, region=EAST, account=ACCOUNT):
    return f"arn:aws:kms:{region}:{account}:key/{key_id(number)}"


def key(number, region=EAST, **fields):
    return {
        "KeyId": key_id(number),
        "Arn": arn(number, region),
        "Status": "collected",
        "KeyManager": "CUSTOMER",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeySpec": "SYMMETRIC_DEFAULT",
        **fields,
    }


def keys(region, data, status="collected"):
    return saved(
        KEYS, region, data if status == "collected" else None, "kms:ListKeys", status
    ).model_copy(update={"api_calls": ("kms:ListKeys", "kms:DescribeKey")})


def rotate(number, **values):
    return {"Status": "collected", "KeyId": key_id(number), **values}


def alias(region, *rows):
    return saved(ALIASES, region, list(rows), "kms:ListAliases")


def settings(where, key, rows):
    return saved(key, where, rows, SETTINGS[key])


def open_project(tmp_path, language, full, *, enabled=(EAST,), legacy=False):
    project = make_project(account_id=ACCOUNT, language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    inventory = [regions(*enabled)] + [
        saved(key, region, {"count": 0, "resources": []}, INVENTORY_ACTIONS[key][0])
        for region in enabled
        for key in REGIONAL_TYPES
    ]
    if legacy:
        name = save_full_snapshot(directory, project, [*inventory, *full])
    else:
        link = save_full_snapshot(
            directory, project, inventory, kind="inventory", started_at=NOW - timedelta(days=1)
        )
        name = save_full_snapshot(directory, project, full, inventory_snapshot=link)
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **kwargs):
        return unalias(call_server_tool(server, name, **kwargs), ACCOUNT)

    def read(**kwargs):
        return tool("phase_facts", detail=True, item_id="7.3", **kwargs)

    tool("phase_start", phase_id="phase-1")
    return directory, name, tool, read


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_3_pages_cited_keys_aliases_and_configured_dependencies(tmp_path, language):
    es = language == "es"
    secret = f"arn:aws:secretsmanager:{EAST}:{ACCOUNT}:secret:example-secret-000001"
    external = arn(90, account=EXTERNAL_ACCOUNT)
    dangling = arn(91)
    queue = f"https://sqs.{EAST}.amazonaws.com/{ACCOUNT}/example-queue"
    topic = f"arn:aws:sns:{EAST}:{ACCOUNT}:example-topic"
    directory, name, tool, read = open_project(
        tmp_path,
        language,
        [
            keys(
                EAST,
                [
                    key(1, KeyState="Disabled"),
                    key(2, KeyState="PendingDeletion"),
                    key(3),
                    key(4, KeySpec="RSA_2048"),
                    key(5, KeyManager="AWS"),
                    key(6, Origin="EXTERNAL"),
                    key(7, KeyState="PendingReplicaDeletion"),
                    *[key(i) for i in range(10, 50)],
                ],
            ),
            keys(WEST, [key(1, WEST)]),
            alias(
                EAST,
                {"AliasName": "alias/example-shared", "TargetKeyId": key_id(1)},
                {"AliasName": "alias/aws/s3"},
            ),
            alias(WEST, {"AliasName": "alias/example-shared", "TargetKeyId": key_id(1)}),
            saved(
                ROTATION,
                EAST,
                [
                    rotate(3, KeyRotationEnabled=False),
                    rotate(4, KeyRotationEnabled=False),
                    rotate(8, KeyRotationEnabled=False),
                    rotate(10, KeyRotationEnabled="false"),
                    rotate(11, Status="access_denied"),
                    *[
                        rotate(i, KeyRotationEnabled=True, RotationPeriodInDays=180)
                        for i in range(12, 50)
                    ],
                ],
                "kms:GetKeyRotationStatus",
            ),
            saved(ROTATION, WEST, [rotate(1, KeyRotationEnabled=True)], "kms:GetKeyRotationStatus"),
            settings(
                "global",
                S3,
                [{"Bucket": "example-bucket", "Region": EAST, "Encryption": [{"KmsKey": arn(1)}]}],
            ),
            settings(
                EAST, TABLES, [{"TableName": "example-table", "Encryption": {"KmsKey": dangling}}]
            ),
            settings(EAST, QUEUES, [{"QueueUrl": queue, "KmsKey": "alias/example-shared"}]),
            settings(EAST, TOPICS, [{"TopicArn": topic, "KmsKey": external}]),
            settings(EAST, SECRETS, [{"ARN": secret}]),
            settings(
                EAST, DETAILS, {secret: {"Status": "collected", "Data": {"KmsKeyId": key_id(2)}}}
            ),
            *[settings(WEST, key, []) for key in (TABLES, QUEUES, TOPICS, SECRETS)],
        ],
        enabled=(EAST, WEST),
    )
    script = tool("phase_start", phase_id=7)
    assert ("rotación automática" if es else "automatic rotation") in script
    first, *rest = pages(read)
    assert len(rest) > 2
    assert ("Resumen: 48 claves" if es else "Summary: 48 keys") in first
    assert ("Filtros:" if es else "Filters:") in first
    assert ("externa" if es else "external") in first
    assert ("revisión provisional" if es else "provisional") in first
    assert all(family in first for family in ("RDS", "EBS", "EFS", "AWS Backup"))
    assert f"{ROTATION} (" in first
    details = "\n".join(rest)
    assert ("Desconocida" if es else "Unknown") in details
    key_label, dep_label = ("Clave", "Dependencia") if es else ("Key", "Dependency")
    rows = data_rows(details, key_label)
    assert len(rows) == 48
    assert data_rows(first, key_label)
    assert all(f"[[evidence:{name}/{KEYS}@" in row for row in rows)
    assert all(
        field in details
        for field in (
            "Disabled",
            "PendingDeletion",
            "PendingReplicaDeletion",
            "AWS_KMS",
            "EXTERNAL",
            "180",
        )
    )
    west = next(row for row in rows if arn(1, WEST) in row)
    assert ("Sin recursos no predeterminados" if es else "No non-default resources") in west
    assert "/inventory/ec2_instances@" in details
    deps = data_rows(details, dep_label)
    assert len(deps) == 5
    assert all("[[evidence:" in row for row in deps)
    assert all(
        f"/{KEYS}@{EAST}]]" in row
        for row in deps
        if external.replace(EXTERNAL_ACCOUNT, "external-account-a") not in row
        and dangling not in row
    )
    assert any(
        "example-bucket" in row and "Disabled" in row and f"/{S3}@global]]" in row for row in deps
    )
    assert any(queue in row and "Disabled" in row and f"/{ALIASES}@{EAST}]]" in row for row in deps)
    assert any(
        "example-secret-000001" in row
        and "PendingDeletion" in row
        and f"/{DETAILS}@{EAST}]]" in row
        for row in deps
    )
    assert any(
        external.replace(EXTERNAL_ACCOUNT, "external-account-a") in row
        and ("Clave externa" if es else "External key") in row
        for row in deps
    )
    assert any(dangling in row and ("Sin resolver" if es else "Unresolved") in row for row in deps)
    alias_rows = data_rows(details, "Alias")
    assert len(alias_rows) == 3
    assert all(f"/{ALIASES}@" in row for row in alias_rows)
    assert any("alias/aws/s3" in row for row in alias_rows)
    for exact in (key_id(1), arn(1), "alias/example-shared"):
        _, *filtered = pages(read, region=EAST, resources=[exact], resource_type="sqs_queue")
        filtered = "\n".join(filtered)
        assert len(data_rows(filtered, key_label)) == 1 and queue in filtered
        assert "example-bucket" not in filtered
    assert external.replace(EXTERNAL_ACCOUNT, "external-account-a") in "\n".join(
        pages(read, resources=[external])
    )
    for filters in (
        {"region": "us-east"},
        {"resources": ["alias/example"]},
        {"resource_type": "sqs"},
    ):
        summary, *filtered = pages(read, **filters)
        assert not data_rows("\n".join(filtered), key_label)
        assert not data_rows("\n".join(filtered), dep_label)
        assert "AWS Backup" in summary
    assert ("Filtros:" if es else "Filters:") in read(identity="example")
    for page in (0, 100):
        assert ("fuera de rango" if es else "out of range") in read(page=page)
    tool("phase_start", phase_id=7)
    (finding,) = [record.entry for record in read_logbook(directory).by_type("proposed_finding")]
    assert finding.item_id == "7.3" and finding.severity == "medium"
    assert ("rotación" if es else "rotation") in finding.title
    assert key_id(3) in finding.description
    assert all(key_id(i) not in finding.description for i in (1, 2, 4, 5, 6, 8, 10, 11))
    assert {citation.key for citation in finding.citations} == {KEYS, ROTATION}


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["empty", "legacy", "failed", "malformed", "scope"])
def test_7_3_absence_requires_verified_key_inventory(tmp_path, language, case):
    es = language == "es"
    rows = [] if case != "legacy" else [key(1)]
    if case == "malformed":
        rows = [{"Status": "collected"}]
    full = [keys(EAST, rows, "access_denied" if case == "failed" else "collected")]
    if case != "legacy":
        full.append(alias(EAST))
        full.append(saved(ROTATION, EAST, [], "kms:GetKeyRotationStatus"))
        full.extend(settings(EAST, k, []) for k in (QUEUES, TOPICS, TABLES, SECRETS))
        full.append(settings("global", S3, []))
    _, name, _, read = open_project(
        tmp_path,
        language,
        full,
        enabled=(EAST, WEST) if case == "scope" else (EAST,),
        legacy=case == "legacy",
    )
    first, *details = pages(read)
    na = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
    assert (na in first) == (case == "empty")
    assert na not in read(region=EAST)
    assert ("Límites:" if es else "Limits:") in first
    if case == "legacy":
        assert f"[[evidence:{name}/{KEYS}@{EAST}]]" in "\n".join(details)
        assert "kms/aliases" in first
        assert ("No recopilada" if es else "Not collected") in first
    if case == "failed":
        assert ("Acceso denegado" if es else "Access denied") in first
    if case == "scope":
        assert ("cobertura regional" if es else "regional coverage") in first
