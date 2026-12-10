"""Regional storage settings via real botocore with only HTTP transport stubbed."""

import gzip
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from botocore.config import Config

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.core.evidence import load_snapshot
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response

REGION = "eu-west-1"
OTHER = "eu-west-2"
INSTANCE = "rds/instance_settings"
CLUSTER = "rds/cluster_settings"
TRANSIT = "rds/transit_parameters"
VOLUMES = "ec2/volume_settings"
DEFAULTS = "ec2/volume_encryption_defaults"
FILES = "efs/file_system_settings"
PLANS = "backup/plans"
VAULTS = "backup/vaults"
PROTECTED = "backup/protected_resources"
PRIVATE = "do-not-archive-storage-test"
KMS = "arn:aws:kms:eu-west-1:123456789012:key/00000000-0000-0000-0000-000000000001"
FS = "fs-00000000000000001"
VOL = "vol-00000000000000001"
VAULT = "arn:aws:backup:eu-west-1:123456789012:backup-vault:synthetic-vault"
PLAN = "00000000-0000-0000-0000-000000000002"
VERSION = "00000000-0000-0000-0000-000000000003"
RDS = "arn:aws:rds:eu-west-1:123456789012:db:synthetic-db"


def xml(op, contents):
    if op.startswith("DescribeDB"):
        contents = f"<{op}Result>{contents}</{op}Result>"
    return f"<{op}Response>{contents}</{op}Response>"


def capture_storage(tmp_path, session, keys, routes, *, mutate=None):
    calls = []
    clients = {}
    for (service, region), dispatch in routes.items():
        client = session.client(
            service, region_name=region, config=Config(retries={"max_attempts": 0})
        )

        def reply(request, event_name, *, dispatch=dispatch, service=service, region=region, **_):
            operation = event_name.rsplit(".", 1)[-1]
            url = urlsplit(request.url)
            params = parse_qs(request.body or url.query)
            calls.append((service, region, operation, url.path, params))
            body, status = dispatch(operation, params, url.path)
            if isinstance(body, dict):
                body = json.dumps(body)
            return response(request, body, status)

        client.meta.events.register("before-send", reply)
        if mutate:
            client.meta.events.register_first("after-call.*.*", mutate)
        clients[service, region] = client
    ctx, _ = context(clients, tuple(dict.fromkeys(region for _, region in routes)))
    owners = [collector for collector in default_collectors() if collector.produces.keys() & keys]
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    for path in root.rglob("*.json.gz"):
        assert PRIVATE.encode() not in gzip.decompress(path.read_bytes()), path
    for path in [*root.rglob("*.json"), tmp_path / "logbook.jsonl"]:
        assert PRIVATE not in path.read_text(), path
    return root, calls


def test_rds_settings_read_each_group_once_and_omit_non_transit_values(tmp_path, session):
    def rds(op, params, _path):
        if op == "DescribeDBInstances":
            if "Marker" in params:
                return xml(
                    op,
                    "<DBInstances><DBInstance><DBInstanceIdentifier>replica</DBInstanceIdentifier>"
                    "<DBParameterGroups><DBParameterGroup><DBParameterGroupName>synthetic-pg</DBParameterGroupName>"
                    "</DBParameterGroup></DBParameterGroups></DBInstance></DBInstances>",
                ), 200
            return xml(
                op,
                f"""<Marker>{PRIVATE}</Marker><DBInstances><DBInstance>
                <DBInstanceIdentifier>synthetic-db</DBInstanceIdentifier><DBInstanceArn>{RDS}</DBInstanceArn>
                <Engine>postgres</Engine><StorageEncrypted>true</StorageEncrypted><KmsKeyId>{KMS}</KmsKeyId>
                <AllocatedStorage>20</AllocatedStorage><BackupRetentionPeriod>7</BackupRetentionPeriod>
                <LatestRestorableTime>2025-01-02T03:04:05Z</LatestRestorableTime>
                <MultiAZ>false</MultiAZ><DeletionProtection>true</DeletionProtection>
                <CertificateDetails><CAIdentifier>rds-ca-rsa2048-g1</CAIdentifier><ValidTill>2026-01-02T03:04:05Z</ValidTill></CertificateDetails>
                <MasterUsername>{PRIVATE}</MasterUsername><PendingModifiedValues><MasterUserPassword>{PRIVATE}</MasterUserPassword></PendingModifiedValues>
                <DBParameterGroups><DBParameterGroup><DBParameterGroupName>synthetic-pg</DBParameterGroupName>
                <ParameterApplyStatus>pending-reboot</ParameterApplyStatus></DBParameterGroup></DBParameterGroups>
                <TagList><Tag><Key>Data-Classification</Key><Value>CONFIDENTIAL</Value></Tag>
                <Tag><Key>pci</Key><Value>{PRIVATE}</Value></Tag><Tag><Key>{PRIVATE}</Key><Value>public</Value></Tag></TagList>
            </DBInstance></DBInstances>""",
            ), 200
        if op == "DescribeDBClusters":
            return xml(
                op,
                """<DBClusters><DBCluster><DBClusterIdentifier>synthetic-cluster</DBClusterIdentifier>
                <Engine>aurora-mysql</Engine><DBClusterParameterGroup>synthetic-cg</DBClusterParameterGroup>
                <BackupRetentionPeriod>3</BackupRetentionPeriod><MultiAZ>true</MultiAZ>
                <DBClusterMembers><DBClusterMember><DBInstanceIdentifier>synthetic-db</DBInstanceIdentifier>
                <DBClusterParameterGroupStatus>in-sync</DBClusterParameterGroupStatus></DBClusterMember></DBClusterMembers>
                <EarliestRestorableTime>2025-01-01T03:04:05Z</EarliestRestorableTime>
            </DBCluster></DBClusters>""",
            ), 200
        if op == "DescribeDBClusterParameters":
            return xml(
                op,
                "<Parameters><Parameter><ParameterName>require_secure_transport</ParameterName>"
                "<ParameterValue>OFF</ParameterValue></Parameter></Parameters>",
            ), 200
        assert op == "DescribeDBParameters"
        if "Marker" in params:
            return xml(
                op,
                f"<Parameters><Parameter><ParameterName>unrelated</ParameterName>"
                f"<ParameterValue>{PRIVATE}</ParameterValue></Parameter></Parameters>",
            ), 200
        return xml(
            op,
            f"<Marker>{PRIVATE}</Marker><Parameters><Parameter><ParameterName>rds.force_ssl</ParameterName>"
            f"<ParameterValue>1</ParameterValue><Description>{PRIVATE}</Description></Parameter></Parameters>",
        ), 200

    def malformed(parsed, event_name, **_):
        if event_name == "after-call.rds.DescribeDBInstances":
            parsed["DBInstances"][0]["BackupRetentionPeriod"] = True

    root, calls = capture_storage(
        tmp_path, session, {INSTANCE, CLUSTER, TRANSIT}, {("rds", REGION): rds}, mutate=malformed
    )
    assert [op for _, _, op, _, _ in calls] == [
        "DescribeDBInstances",
        "DescribeDBInstances",
        "DescribeDBClusters",
        "DescribeDBParameters",
        "DescribeDBParameters",
        "DescribeDBClusterParameters",
    ]
    for _, _, op, _, params in calls[3:]:
        field = (
            "DBClusterParameterGroupName"
            if op == "DescribeDBClusterParameters"
            else "DBParameterGroupName"
        )
        assert params[field] == [
            "synthetic-cg" if field.startswith("DBCluster") else "synthetic-pg"
        ]
        assert params["Filters.Filter.1.Name"] == ["parameter-name"]
        assert {params[f"Filters.Filter.1.Values.Value.{i}"][0] for i in (1, 2)} == {
            "rds.force_ssl",
            "require_secure_transport",
        }
    assert _saved(root, INSTANCE, REGION)["data"] == [
        {
            "DBInstanceIdentifier": "synthetic-db",
            "DBInstanceArn": RDS,
            "Engine": "postgres",
            "StorageEncrypted": True,
            "KmsKeyId": KMS,
            "AllocatedStorage": 20,
            "LatestRestorableTime": "2025-01-02T03:04:05Z",
            "MultiAZ": False,
            "DeletionProtection": True,
            "CertificateDetails": {
                "CAIdentifier": "rds-ca-rsa2048-g1",
                "ValidTill": "2026-01-02T03:04:05Z",
            },
            "DBParameterGroups": [
                {"DBParameterGroupName": "synthetic-pg", "ParameterApplyStatus": "pending-reboot"}
            ],
            "Tags": {"data-classification": "confidential"},
        },
        {
            "DBInstanceIdentifier": "replica",
            "DBParameterGroups": [{"DBParameterGroupName": "synthetic-pg"}],
        },
    ]
    assert _saved(root, CLUSTER, REGION)["data"] == [
        {
            "DBClusterIdentifier": "synthetic-cluster",
            "Engine": "aurora-mysql",
            "DBClusterParameterGroup": "synthetic-cg",
            "BackupRetentionPeriod": 3,
            "MultiAZ": True,
            "EarliestRestorableTime": "2025-01-01T03:04:05Z",
            "DBClusterMembers": [
                {"DBInstanceIdentifier": "synthetic-db", "DBClusterParameterGroupStatus": "in-sync"}
            ],
        },
    ]
    assert _saved(root, TRANSIT, REGION)["data"] == [
        {
            "DBParameterGroupName": "synthetic-pg",
            "Parameters": [{"ParameterName": "rds.force_ssl", "ParameterValue": "1"}],
        },
        {
            "DBClusterParameterGroupName": "synthetic-cg",
            "Parameters": [{"ParameterName": "require_secure_transport", "ParameterValue": "off"}],
        },
    ]
    raw = _archive(root, "rds", "DescribeDBParameters", REGION)
    assert [page["response"]["Parameters"] for page in raw] == [
        [{"ParameterName": "rds.force_ssl", "ParameterValue": "1"}],
        [],
    ]
    assert all(page["params"] == {"DBParameterGroupName": "synthetic-pg"} for page in raw)


@pytest.mark.parametrize("mode", ["ok", "failed", "invalid", "repeat"])
def test_volume_listing_is_atomic_but_defaults_are_once_per_region(tmp_path, session, mode):
    def ec2(op, params, _path):
        if op == "GetEbsEncryptionByDefault":
            return xml(op, "<ebsEncryptionByDefault>false</ebsEncryptionByDefault>"), 200
        if op == "GetEbsDefaultKmsKeyId":
            return xml(op, f"<kmsKeyId>{KMS}</kmsKeyId>"), 200
        assert op == "DescribeVolumes"
        if "NextToken" not in params:
            assert "MaxResults" in params
            return xml(
                op,
                f"""<nextToken>{PRIVATE}</nextToken><volumeSet><item>
                <volumeId>{VOL}</volumeId><size>40</size><encrypted>false</encrypted>
                <attachmentSet><item><instanceId>i-00000000000000001</instanceId><deleteOnTermination>true</deleteOnTermination>
                <device>{PRIVATE}</device></item></attachmentSet>
                <tagSet><item><key>SENSITIVITY</key><value>Restricted</value></item></tagSet>
            </item></volumeSet>""",
            ), 200
        assert params["NextToken"] == [PRIVATE]
        if mode == "failed":
            return (
                f"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>{PRIVATE}</Message></Error></Errors></Response>",
                403,
            )
        if mode == "invalid":
            return xml(op, "<volumeSet><item><encrypted>true</encrypted></item></volumeSet>"), 200
        token = f"<nextToken>{PRIVATE}</nextToken>" if mode == "repeat" else ""
        return xml(
            op,
            f"{token}<volumeSet><item><volumeId>vol-00000000000000002</volumeId></item></volumeSet>",
        ), 200

    def empty(op, params, path):
        if op == "DescribeVolumes":
            return xml(op, "<volumeSet/>"), 200
        return ec2(op, params, path)

    root, calls = capture_storage(
        tmp_path, session, {DEFAULTS, VOLUMES}, {("ec2", REGION): ec2, ("ec2", OTHER): empty}
    )
    for region in (REGION, OTHER):
        assert [op for _, r, op, _, _ in calls if r == region] == [
            "DescribeVolumes",
            *(["DescribeVolumes"] if region == REGION else []),
            "GetEbsEncryptionByDefault",
            "GetEbsDefaultKmsKeyId",
        ]
        assert _saved(root, DEFAULTS, region)["data"] == {
            "EbsEncryptionByDefault": False,
            "KmsKeyId": KMS,
        }
    assert _saved(root, VOLUMES, OTHER)["data"] == []
    saved = _saved(root, VOLUMES, REGION)
    if mode == "ok":
        assert saved["status"] == "collected"
        assert saved["data"] == [
            {
                "VolumeId": VOL,
                "Size": 40,
                "Encrypted": False,
                "Tags": {"sensitivity": "restricted"},
                "Attachments": [{"InstanceId": "i-00000000000000001", "DeleteOnTermination": True}],
            },
            {"VolumeId": "vol-00000000000000002"},
        ]
    else:
        assert saved["status"] in {"error", "access_denied"} and saved["data"] is None


@pytest.mark.parametrize("mode", ["ok", "denied"])
def test_efs_paginates_and_distinguishes_policy_absence_from_denial(tmp_path, session, mode):
    def efs(op, params, path):
        if op == "DescribeFileSystems":
            if "Marker" in params:
                assert params["Marker"] == [PRIVATE]
                return {"FileSystems": [{"FileSystemId": "fs-00000000000000002"}]}, 200
            return {
                "FileSystems": [
                    {
                        "FileSystemId": FS,
                        "Encrypted": True,
                        "KmsKeyId": KMS,
                        "AvailabilityZoneName": "eu-west-1a",
                        "Name": PRIVATE,
                        "SizeInBytes": {"Value": 2048},
                        "Tags": [
                            {"Key": "PCI", "Value": "PCI"},
                            {"Key": "confidentiality", "Value": [PRIVATE]},
                        ],
                    }
                ],
                "NextMarker": PRIVATE,
            }, 200
        assert op == "DescribeBackupPolicy"
        if FS in path:
            return {"BackupPolicy": {"Status": "ENABLED"}}, 200
        code = "PolicyNotFound" if mode == "ok" else "AccessDeniedException"
        return {"Code": code, "Message": PRIVATE}, 404 if mode == "ok" else 403

    def malformed(parsed, event_name, **_):
        if event_name == "after-call.efs.DescribeFileSystems":
            for row in parsed["FileSystems"]:
                if row["FileSystemId"] != FS:
                    row["Tags"] = PRIVATE

    root, calls = capture_storage(
        tmp_path, session, {FILES}, {("efs", REGION): efs}, mutate=malformed
    )
    assert [op for _, _, op, _, _ in calls] == [
        "DescribeFileSystems",
        "DescribeFileSystems",
        "DescribeBackupPolicy",
        "DescribeBackupPolicy",
    ]
    saved = _saved(root, FILES, REGION)
    if mode == "ok":
        assert saved["data"] == [
            {
                "FileSystemId": FS,
                "Encrypted": True,
                "KmsKeyId": KMS,
                "AvailabilityZoneName": "eu-west-1a",
                "SizeInBytes": {"Value": 2048},
                "Tags": {"pci": "pci"},
                "BackupPolicy": {"Status": "ENABLED"},
            },
            {"FileSystemId": "fs-00000000000000002", "BackupPolicy": {"Status": "NOT_CONFIGURED"}},
        ]
    else:
        assert saved["status"] in {"error", "access_denied"} and saved["data"] is None


def backup_responses(op, params, path):
    if op == "ListBackupPlans":
        if "nextToken" in params:
            return {"BackupPlansList": []}, 200
        return {
            "BackupPlansList": [
                {"BackupPlanId": PLAN, "VersionId": VERSION, "BackupPlanName": PRIVATE}
            ],
            "NextToken": PRIVATE,
        }, 200
    if op == "GetBackupPlan":
        assert path == f"/backup/plans/{PLAN}/" and params["versionId"] == [VERSION]
        return {
            "BackupPlanId": PLAN,
            "VersionId": VERSION,
            "BackupPlan": {
                "BackupPlanName": PRIVATE,
                "Rules": [
                    {
                        "RuleName": PRIVATE,
                        "TargetBackupVaultName": "synthetic-vault",
                        "EnableContinuousBackup": True,
                        "Lifecycle": {
                            "DeleteAfterDays": 35,
                            "MoveToColdStorageAfterDays": 90,
                            "DeleteAfterEvent": PRIVATE,
                        },
                        "CopyActions": [
                            {
                                "DestinationBackupVaultArn": VAULT,
                                "Lifecycle": {"DeleteAfterDays": 120},
                            }
                        ],
                        "RecoveryPointTags": {"pci": PRIVATE},
                    },
                    {"RuleName": PRIVATE, "EnableContinuousBackup": "false"},
                ],
            },
        }, 200
    if op == "ListBackupVaults":
        if "nextToken" in params:
            return {"BackupVaultList": []}, 200
        return {
            "BackupVaultList": [
                {
                    "BackupVaultArn": VAULT,
                    "BackupVaultName": "synthetic-vault",
                    "EncryptionKeyArn": KMS,
                    "Locked": True,
                    "MinRetentionDays": 7,
                    "MaxRetentionDays": 120,
                    "CreatorRequestId": PRIVATE,
                }
            ],
            "NextToken": PRIVATE,
        }, 200
    assert op == "ListProtectedResources"
    if "nextToken" in params:
        return {"Results": []}, 200
    return {
        "Results": [
            {
                "ResourceArn": RDS,
                "ResourceType": "RDS",
                "ResourceName": PRIVATE,
                "LastBackupTime": 1735787045,
                "LastBackupVaultArn": VAULT,
            }
        ],
        "NextToken": PRIVATE,
    }, 200


def test_backup_saves_only_plan_recovery_and_retention_settings(tmp_path, session):
    def malformed(parsed, event_name, **_):
        if event_name == "after-call.backup.GetBackupPlan":
            parsed["BackupPlan"]["Rules"][0]["Lifecycle"]["MoveToColdStorageAfterDays"] = []
            parsed["BackupPlan"]["Rules"][1]["EnableContinuousBackup"] = PRIVATE

    root, _ = capture_storage(
        tmp_path,
        session,
        {PLANS, VAULTS, PROTECTED},
        {("backup", REGION): backup_responses},
        mutate=malformed,
    )
    assert _saved(root, PLANS, REGION)["data"] == [
        {
            "BackupPlanId": PLAN,
            "VersionId": VERSION,
            "Rules": [
                {
                    "TargetBackupVaultName": "synthetic-vault",
                    "EnableContinuousBackup": True,
                    "Lifecycle": {"DeleteAfterDays": 35},
                    "CopyActions": [
                        {"DestinationBackupVaultArn": VAULT, "Lifecycle": {"DeleteAfterDays": 120}}
                    ],
                },
                {},
            ],
        }
    ]
    assert _saved(root, VAULTS, REGION)["data"] == [
        {
            "BackupVaultArn": VAULT,
            "BackupVaultName": "synthetic-vault",
            "EncryptionKeyArn": KMS,
            "Locked": True,
            "MinRetentionDays": 7,
            "MaxRetentionDays": 120,
        },
    ]
    assert _saved(root, PROTECTED, REGION)["data"] == [
        {
            "ResourceArn": RDS,
            "ResourceType": "RDS",
            "LastBackupTime": "2025-01-02T03:04:05Z",
            "LastBackupVaultArn": VAULT,
        },
    ]


def test_legacy_snapshot_without_store_settings_still_loads(tmp_path):
    ctx, _ = context({})
    result = take_snapshot(tmp_path, ctx, collectors=[])
    snapshot = load_snapshot(tmp_path / "snapshots" / result.name)
    assert snapshot.manifest.account_id == ctx.account_id
    assert all(
        snapshot.get(key, REGION) is None
        for key in (INSTANCE, CLUSTER, TRANSIT, VOLUMES, DEFAULTS, FILES, PLANS, VAULTS, PROTECTED)
    )
