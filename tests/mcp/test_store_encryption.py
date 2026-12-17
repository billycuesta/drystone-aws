"""Review encryption only from saved, synthetic AWS configurations."""

import pytest

from drystone.logbook.store import read_logbook
from tests.mcp.test_data_store_inventory import (
    EAST,
    TYPES,
    buckets,
    regional,
    regions,
    review,
    saved,
)
from tests.mcp.test_workload_inventory import data_rows, pages

S3 = "s3/bucket_settings"
POLICIES = "s3/bucket_policies"
DB = "rds/instance_settings"
CLUSTER = "rds/cluster_settings"
PARAMS = "rds/transit_parameters"
TABLES = "dynamodb/table_settings"
QUEUES = "sqs/queue_settings"
TOPICS = "sns/topic_settings"
VOLUMES = "ec2/volume_settings"
DEFAULTS = "ec2/volume_encryption_defaults"
EFS = "efs/file_system_settings"
KMS = "kms/keys"
ACTIONS = {
    S3: (
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetLifecycleConfiguration",
        "s3:GetBucketTagging",
    ),
    POLICIES: ("s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketPolicy"),
    DB: ("rds:DescribeDBInstances",),
    CLUSTER: ("rds:DescribeDBClusters",),
    PARAMS: (
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "rds:DescribeDBParameters",
        "rds:DescribeDBClusterParameters",
    ),
    TABLES: ("dynamodb:ListTables",),
    QUEUES: ("sqs:ListQueues",),
    TOPICS: ("sns:ListTopics",),
    VOLUMES: ("ec2:DescribeVolumes",),
    DEFAULTS: ("ec2:GetEbsEncryptionByDefault", "ec2:GetEbsDefaultKmsKeyId"),
    EFS: ("elasticfilesystem:DescribeFileSystems", "elasticfilesystem:DescribeBackupPolicy"),
    KMS: ("kms:ListKeys", "kms:DescribeKey"),
}


def evidence(key, data, status="collected"):
    actions = ACTIONS[key]
    if key in (S3, POLICIES) and data == []:
        actions = actions[:1]
    if data and key in (TABLES, QUEUES, TOPICS):
        actions += {
            TABLES: (
                "dynamodb:DescribeTable",
                "dynamodb:DescribeContinuousBackups",
                "dynamodb:DescribeTimeToLive",
                "dynamodb:ListTagsOfResource",
            ),
            QUEUES: ("sqs:GetQueueAttributes", "sqs:ListQueueTags"),
            TOPICS: ("sns:GetTopicAttributes", "sns:ListTagsForResource"),
        }[key]
    return saved(
        key, "global" if key in (S3, POLICIES) else EAST, data, actions[0], status
    ).model_copy(update={"api_calls": actions})


def start(tmp_path, language, full, *, names=(), populated=False, mode="linked"):
    directory, _, tool, _ = review(
        tmp_path,
        language,
        [regions(EAST), buckets(*names), *regional(EAST, populated=populated)],
        mode=mode,
        full=full,
    )
    script = tool("phase_start", phase_id=7)

    def read(item, **filters):
        return pages(
            lambda **args: tool("phase_facts", item_id=item, detail=True, **args), **filters
        )

    return directory, tool, read, script


def findings(directory):
    return {f.proposal.item_id: f.proposal for f in read_logbook(directory).findings().values()}


@pytest.mark.parametrize("language", ["en", "es"])
def test_at_rest_pages_rows_and_proposes_only_explicitly_unencrypted_stores(tmp_path, language):
    es = language == "es"
    db, cluster, table, queue, topic, fs, vol = (row[-1] for row in TYPES)
    customer = "00000000-0000-4000-a000-000000000001"
    unknown = "00000000-0000-4000-a000-000000000002"
    names = ["example-bucket", *[f"example-page-{i:02}" for i in range(34)]]
    s3 = [{"Bucket": name, "Region": EAST, "Encryption": []} for name in names]
    directory, tool, read, script = start(
        tmp_path,
        language,
        [
            evidence(S3, s3),
            evidence(DB, [{"DBInstanceIdentifier": db, "StorageEncrypted": False}]),
            evidence(
                CLUSTER,
                [{"DBClusterIdentifier": cluster, "StorageEncrypted": True, "KmsKeyId": customer}],
            ),
            evidence(TABLES, [{"TableName": table}]),
            evidence(
                QUEUES, [{"QueueUrl": queue, "Encrypted": True, "SqsManagedSseEnabled": True}]
            ),
            evidence(TOPICS, [{"TopicArn": topic, "Encrypted": False}]),
            evidence(VOLUMES, [{"VolumeId": vol, "Encrypted": True, "KmsKeyId": unknown}]),
            evidence(DEFAULTS, {"EbsEncryptionByDefault": False, "KmsKeyId": "alias/aws/ebs"}),
            evidence(EFS, [{"FileSystemId": fs, "Encrypted": "false"}]),
            evidence(KMS, [{"KeyId": customer, "Status": "collected", "KeyManager": "CUSTOMER"}]),
        ],
        names=names,
        populated=True,
    )
    first, *details = read("7.2")
    rows = data_rows("\n".join(details), "Almacén" if es else "Store")
    assert len(details) >= 3
    assert len(rows) == 42
    assert data_rows(first, "Almacén" if es else "Store")
    assert ("siempre cifran" if es else "always encrypt") in first and "DynamoDB" in first
    assert "provisional" in first and "provisional" in script
    assert ("clave desconocida" if es else "unknown key") in first
    assert all("[[evidence:" in row for row in rows)
    by_id = {row.split(" | ")[3]: row for row in rows}
    for value, key in (
        (db, DB),
        (cluster, CLUSTER),
        (table, TABLES),
        (queue, QUEUES),
        (topic, TOPICS),
        (fs, EFS),
        (vol, VOLUMES),
    ):
        shown = value.replace(
            "000000000000",
            "external-account-a"
            if value.startswith("arn:")
            else ("cuenta externa A" if es else "external account A"),
        )
        assert f"/{key}@{EAST}]]" in by_id[shown]
    assert "/kms/keys@" in by_id[cluster] and customer in by_id[cluster]
    assert ("administrada por el cliente" if es else "customer-managed") in by_id[cluster]
    shown_queue = queue.replace("000000000000", "cuenta externa A" if es else "external account A")
    assert ("propiedad de AWS" if es else "AWS-owned") in by_id[shown_queue]
    assert ("desconocido" if es else "unknown") in by_id[fs]
    assert "alias/aws/ebs" in first and f"/{DEFAULTS}@{EAST}]]" in first
    assert ("KMS administrada por AWS" if es else "AWS-managed KMS") in first
    assert ("deshabilitado" if es else "disabled") in first
    assert (
        len(
            data_rows(
                "\n".join(
                    read("7.2", region=EAST, resource_type="s3_bucket", resources=[names[0]])[1:]
                ),
                "Almacén" if es else "Store",
            )
        )
        == 1
    )
    assert not data_rows(
        "\n".join(read("7.2", resources=["example-"])), "Almacén" if es else "Store"
    )
    tool("phase_start", phase_id=7)
    assert len(read_logbook(directory).findings()) == 1
    proposals = findings(directory)
    assert set(proposals) == {"7.2"}
    finding = proposals["7.2"]
    assert finding.severity == "high" and finding.origin == "engine_proposed"
    assert db in finding.description and topic.replace("000000000000", "external-account-a") in (
        finding.description
    )
    assert all(value not in finding.description for value in (fs, vol, queue, table, names[0]))
    assert {c.key for c in finding.citations} == {DB, TOPICS}


@pytest.mark.parametrize("language", ["en", "es"])
def test_bucket_saved_encryption_distinguishes_provider_customer_and_default(tmp_path, language):
    customer = "00000000-0000-4000-a000-000000000003"
    names = ("example-provider", "example-customer", "example-default")
    _, _, read, _ = start(
        tmp_path,
        language,
        [
            evidence(
                S3,
                [
                    {"Bucket": names[0], "Region": EAST, "Encryption": [{"Algorithm": "AES256"}]},
                    {
                        "Bucket": names[1],
                        "Region": EAST,
                        "Encryption": [{"Algorithm": "aws:kms", "KmsKey": customer}],
                    },
                    {"Bucket": names[2], "Region": EAST, "Encryption": []},
                ],
            ),
            evidence(KMS, [{"KeyId": customer, "Status": "collected", "KeyManager": "CUSTOMER"}]),
        ],
        names=names,
    )
    first, *details = read("7.2")
    header = "Almacén" if language == "es" else "Store"
    rows = {row.split(" | ")[3]: row for row in data_rows("\n".join(details), header)}
    assert "encrypted=3" in first if language == "en" else "cifrados=3" in first
    assert ("proveedor" if language == "es" else "provider-managed") in rows[names[0]]
    assert "AES256" in rows[names[0]] and f"/{S3}@global]]" in rows[names[0]]
    assert ("cliente" if language == "es" else "customer-managed") in rows[names[1]]
    assert customer in rows[names[1]] and f"/{KMS}@{EAST}]]" in rows[names[1]]
    assert f"/{S3}@global]]" in rows[names[1]]
    assert "AES256" not in rows[names[2]]
    assert ("predeterminado" if language == "es" else "default") in rows[names[2]]
    assert f"/{S3}@global]]" in rows[names[2]]
    filtered = "\n".join(read("7.2", region=EAST, resource_type="s3_bucket", resources=[names[0]]))
    assert names[0] in filtered and names[1] not in filtered


def policy(bucket, *, status="readable", statement=None):
    body = {"status": status}
    if statement is not None:
        body["Policy"] = {"Statement": [statement]}
    return {"bucket": bucket, "status": "readable", "region": EAST, "policy": body}


def deny(bucket, **overrides):
    arn = f"arn:aws:s3:::{bucket}"
    return {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [arn, f"{arn}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        **overrides,
    }


@pytest.mark.parametrize("language", ["en", "es"])
def test_transit_distinguishes_full_transport_denials_applied_parameters_and_unknowns(
    tmp_path, language
):
    es = language == "es"
    names = (
        "example-strict",
        "example-absent",
        "example-partial",
        "example-denied",
        "example-exception",
    )
    dbs = [
        {
            "DBInstanceIdentifier": f"example-{group}",
            "Engine": "postgres",
            "DBParameterGroups": [{"DBParameterGroupName": group, "ParameterApplyStatus": state}],
            "CertificateDetails": {
                "CAIdentifier": "rds-ca-rsa2048-g1",
                "ValidTill": "2030-01-02T03:04:05Z",
            },
        }
        for group, state in (
            ("on", "in-sync"),
            ("off", "in-sync"),
            ("pending", "pending-reboot"),
            ("missing", "in-sync"),
        )
    ]
    cluster = {
        "DBClusterIdentifier": "example-cluster",
        "Engine": "aurora-mysql",
        "DBClusterParameterGroup": "example-cg",
        "DBClusterMembers": [
            {"DBInstanceIdentifier": "example-member", "DBClusterParameterGroupStatus": "in-sync"}
        ],
    }
    directory, _, read, script = start(
        tmp_path,
        language,
        [
            evidence(
                POLICIES,
                [
                    policy(names[0], statement=deny(names[0])),
                    policy(names[1], status="verified absence"),
                    policy(
                        names[2], statement=deny(names[2], Resource=f"arn:aws:s3:::{names[2]}/*")
                    ),
                    policy(names[3], status="denied"),
                    policy(
                        names[4],
                        statement=deny(
                            names[4],
                            Condition={
                                "Bool": {
                                    "aws:SecureTransport": "false",
                                    "aws:PrincipalIsAWSService": "false",
                                }
                            },
                        ),
                    ),
                ],
            ),
            evidence(DB, dbs),
            evidence(CLUSTER, [cluster]),
            evidence(
                PARAMS,
                [
                    {
                        "DBParameterGroupName": group,
                        "Parameters": [{"ParameterName": "rds.force_ssl", "ParameterValue": val}],
                    }
                    for group, val in (("on", "1"), ("off", "0"), ("pending", "0"))
                ]
                + [
                    {
                        "DBClusterParameterGroupName": "example-cg",
                        "Parameters": [
                            {"ParameterName": "require_secure_transport", "ParameterValue": "on"}
                        ],
                    }
                ],
            ),
        ],
        names=names,
    )
    first, *details = read("7.8")
    label = "Almacén" if es else "Store"
    rows = data_rows("\n".join(details), label)
    assert len(rows) == 10 and data_rows(first, label)
    assert all(f"{word}" in first for word in ("Redshift", "EFS", "DynamoDB", "provisional"))
    assert ("certificado" if es else "certificate") in first.lower() and "provisional" in script
    by_id = {row.split(" | ")[3]: row for row in rows}
    required = "exigido" if es else "required"
    off = "no exigido" if es else "not required"
    unknown = "desconocido" if es else "unknown"
    for value in (*names, *(row["DBInstanceIdentifier"] for row in dbs), "example-cluster"):
        row = by_id[value]
        state = (
            required
            if value in (names[0], "example-on", "example-cluster")
            else off
            if value in (names[1], "example-off")
            else unknown
        )
        assert row.split(" | ")[4] == state
        if value in names:
            assert f"/{POLICIES}@global]]" in row
        else:
            assert f"/{PARAMS}@{EAST}]]" in row
    assert "rds-ca-rsa2048-g1" in by_id["example-on"] and "2030-01-02" in by_id["example-on"]
    selected = read("7.8", resource_type="rds_cluster", resources=["example-cluster"], region=EAST)
    assert data_rows("\n".join(selected[1:]), label) == [by_id["example-cluster"]]
    assert not data_rows("\n".join(read("7.8", resource_type="RDS_CLUSTER")), label)
    proposals = findings(directory)
    assert set(proposals) == {"7.8"}
    finding = proposals["7.8"]
    assert finding.severity == "medium" and finding.origin == "engine_proposed"
    assert names[1] in finding.description and "example-off" in finding.description
    assert all(
        value not in finding.description
        for value in (*names[2:], "example-pending", "example-missing")
    )
    assert {c.key for c in finding.citations} == {POLICIES, PARAMS, DB}


@pytest.mark.parametrize("language", ["en", "es"])
def test_transit_does_not_infer_enforcement_from_conflicting_applied_groups(tmp_path, language):
    es = language == "es"
    cluster = {
        "DBClusterIdentifier": "example-cluster",
        "Engine": "aurora-postgresql",
        "DBClusterParameterGroup": "example-cluster-group",
        "DBClusterMembers": [
            {
                "DBInstanceIdentifier": "example-member",
                "DBClusterParameterGroupStatus": "in-sync",
            }
        ],
    }
    instance = {
        "DBInstanceIdentifier": "example-member",
        "Engine": "aurora-postgresql",
        "DBClusterIdentifier": "example-cluster",
        "DBParameterGroups": [
            {
                "DBParameterGroupName": "example-instance-group",
                "ParameterApplyStatus": "in-sync",
            }
        ],
    }
    params = [
        {key: name, "Parameters": [{"ParameterName": "rds.force_ssl", "ParameterValue": val}]}
        for key, name, val in (
            ("DBClusterParameterGroupName", "example-cluster-group", "0"),
            ("DBParameterGroupName", "example-instance-group", "1"),
        )
    ]
    directory, tool, read, _ = start(
        tmp_path,
        language,
        [
            evidence(POLICIES, []),
            evidence(DB, [instance]),
            evidence(CLUSTER, [cluster]),
            evidence(PARAMS, params),
        ],
    )
    first, *details = read("7.8")
    assert ("desconocido=2" if es else "unknown=2") in first
    assert ("Página fuera de rango" if es else "Page out of range") in tool(
        "phase_facts", item_id="7.8", page=0
    )
    rows = data_rows("\n".join(details), "Almacén" if es else "Store")
    assert len(rows) == 2
    for row in rows:
        assert row.split(" | ")[4] == ("desconocido" if es else "unknown")
        assert all(f"/{key}@{EAST}]]" in row for key in (DB, CLUSTER, PARAMS))
    assert not findings(directory)


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["empty", "failed", "legacy", "missing", "malformed"])
def test_applicability_requires_verified_account_wide_absence(tmp_path, language, case):
    es = language == "es"
    full = [
        evidence(key, [])
        for key in (S3, POLICIES, PARAMS, CLUSTER, TABLES, QUEUES, TOPICS, VOLUMES, EFS)
    ]
    full.append(evidence(DEFAULTS, {"EbsEncryptionByDefault": True, "KmsKeyId": "alias/aws/ebs"}))
    if case == "failed":
        full.append(evidence(DB, None, "access_denied"))
    elif case != "missing":
        full.append(evidence(DB, [{"DBInstanceIdentifier": False}] if case == "malformed" else []))
    directory, _, read, _ = start(
        tmp_path, language, full, mode="legacy" if case == "legacy" else "linked"
    )
    for item in ("7.2", "7.8"):
        first = read(item)[0]
        proposal = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
        assert (proposal in first) is (case == "empty")
        assert proposal not in read(item, region=EAST)[0]
        if case in ("legacy", "missing"):
            assert ("No recopilada" if es else "Not collected") in first
        if case == "failed":
            assert ("Acceso denegado" if es else "Access denied") in first
        if case == "malformed":
            assert ("Evidencia no válida" if es else "Malformed evidence") in first
    assert not findings(directory)
