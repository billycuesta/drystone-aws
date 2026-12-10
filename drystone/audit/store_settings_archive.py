"""Closed projections shared by store settings evidence and raw API custody."""

import json
import re
from collections.abc import Mapping
from datetime import datetime

from drystone.audit.s3_destination_archive import LOCATION, archive_params, project_read

BUCKET_COLLECTOR = "bucket_settings"
TABLE_COLLECTOR = "table_settings"
QUEUE_COLLECTOR = "queue_settings"
TOPIC_COLLECTOR = "topic_settings"
BUCKETS = "s3/bucket_settings"
TABLES = "dynamodb/table_settings"
QUEUES = "sqs/queue_settings"
TOPICS = "sns/topic_settings"

_BUCKET_ACTIONS = {
    "ListBuckets": "s3:ListAllMyBuckets",
    LOCATION: "s3:GetBucketLocation",
    "GetBucketEncryption": "s3:GetEncryptionConfiguration",
    "GetBucketVersioning": "s3:GetBucketVersioning",
    "GetObjectLockConfiguration": "s3:GetBucketObjectLockConfiguration",
    "GetBucketLifecycleConfiguration": "s3:GetLifecycleConfiguration",
    "GetBucketTagging": "s3:GetBucketTagging",
}
_TABLE_ACTIONS = {
    op: f"dynamodb:{op}"
    for op in (
        "ListTables",
        "DescribeTable",
        "DescribeContinuousBackups",
        "DescribeTimeToLive",
        "ListTagsOfResource",
    )
}
_QUEUE_ACTIONS = {op: f"sqs:{op}" for op in ("ListQueues", "GetQueueAttributes", "ListQueueTags")}
_TOPIC_ACTIONS = {
    op: f"sns:{op}" for op in ("ListTopics", "GetTopicAttributes", "ListTagsForResource")
}
ACTIONS = {**_BUCKET_ACTIONS, **_TABLE_ACTIONS, **_QUEUE_ACTIONS, **_TOPIC_ACTIONS}
PRODUCES = {
    BUCKETS: tuple(_BUCKET_ACTIONS.values()),
    TABLES: tuple(_TABLE_ACTIONS.values()),
    QUEUES: tuple(_QUEUE_ACTIONS.values()),
    TOPICS: tuple(_TOPIC_ACTIONS.values()),
}
OPERATIONS = {
    *((BUCKET_COLLECTOR, "s3", op) for op in _BUCKET_ACTIONS),
    *((TABLE_COLLECTOR, "dynamodb", op) for op in _TABLE_ACTIONS),
    *((QUEUE_COLLECTOR, "sqs", op) for op in _QUEUE_ACTIONS),
    *((TOPIC_COLLECTOR, "sns", op) for op in _TOPIC_ACTIONS),
}

TAG_KEYS = {"data-classification", "sensitivity", "confidentiality", "pci"}
TAG_VALUES = {"public", "internal", "confidential", "restricted", "pci"}
QUEUE_ATTRIBUTES = ("KmsMasterKeyId", "SqsManagedSseEnabled", "MessageRetentionPeriod")
TOKEN_FIELDS = {
    "ListBuckets": "ContinuationToken",
    "ListTables": "LastEvaluatedTableName",
    "ListQueues": "NextToken",
    "ListTopics": "NextToken",
    "ListTagsOfResource": "NextToken",
}
_ABSENT = {
    "GetBucketEncryption": ("ServerSideEncryptionConfigurationNotFoundError", {"Encryption": []}),
    "GetObjectLockConfiguration": (
        "ObjectLockConfigurationNotFoundError",
        {"ObjectLock": {"Enabled": False}},
    ),
    "GetBucketLifecycleConfiguration": ("NoSuchLifecycleConfiguration", {"Lifecycle": []}),
    "GetBucketTagging": ("NoSuchTagSet", {"Tags": []}),
}
_ERROR_CODES = {code for code, _ in _ABSENT.values()} | {
    "AccessDenied",
    "AccessDeniedException",
    "Forbidden",
    "UnauthorizedOperation",
    "ResourceNotFoundException",
    "NoSuchBucket",
    "QueueDoesNotExist",
    "AWS.SimpleQueueService.NonExistentQueue",
    "NotFound",
    "NotFoundException",
    "MalformedStoreResponse",
    "Throttling",
    "ThrottlingException",
}
_TABLE = re.compile(r"[A-Za-z0-9_.-]{3,255}")
_REGION = r"[a-z]{2,5}(?:-[a-z0-9]+)+-[0-9]+"
_PARTITION = r"aws(?:-[a-z0-9]+)*"
_TABLE_ARN = re.compile(
    rf"arn:{_PARTITION}:dynamodb:{_REGION}:[0-9]{{12}}:table/[A-Za-z0-9_.-]{{3,255}}"
)
_TOPIC_ARN = re.compile(
    rf"arn:{_PARTITION}:sns:{_REGION}:[0-9]{{12}}:[A-Za-z0-9_-]{{1,256}}(?:\.fifo)?"
)
_QUEUE_URL = re.compile(
    rf"https://(?:sqs(?:-fips)?\.{_REGION}|{_REGION}\.queue|queue)\.(?:amazonaws\.com(?:\.cn)?|api\.aws)/[0-9]{{12}}/[A-Za-z0-9_-]{{1,80}}(?:\.fifo)?"
)
_KEY_ID = r"(?:[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}|mrk-[a-fA-F0-9]{32})"
_KMS = re.compile(
    rf"(?:arn:{_PARTITION}:kms:{_REGION}:[0-9]{{12}}:key/{_KEY_ID}|(?:arn:{_PARTITION}:kms:{_REGION}:[0-9]{{12}}:)?alias/[A-Za-z0-9/_-]{{1,256}}|{_KEY_ID})"
)


class MalformedStoreResponse(ValueError):
    """The listing or detail response does not have its required structure."""


def _mapping(value):
    return value if isinstance(value, Mapping) else {}


def _required_mapping(value):
    if not isinstance(value, Mapping):
        raise MalformedStoreResponse
    return value


def _list(value):
    if not isinstance(value, list):
        raise MalformedStoreResponse
    return value


def _matches(value, pattern):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _enum(value, *choices):
    return value if isinstance(value, str) and value in choices else None


def _boolean(value):
    return value if type(value) is bool else None


def _text_bool(value):
    return {"true": True, "false": False}.get(value) if isinstance(value, str) else None


def _number(value, low=0, high=2**31 - 1):
    return value if type(value) is int and low <= value <= high else None


def _text_number(value, low, high):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}", value):
        value = int(value)
    return _number(value, low, high)


def _fields(**fields):
    return {key: value for key, value in fields.items() if value is not None}


def _tags(rows):
    pairs = set()
    for row in rows:
        tag = _required_mapping(row)
        key, value = tag.get("Key"), tag.get("Value")
        if isinstance(key, str) and isinstance(value, str):
            pair = key.casefold(), value.casefold()
            if pair[0] in TAG_KEYS and pair[1] in TAG_VALUES:
                pairs.add(pair)
    return [{"Key": key, "Value": value} for key, value in sorted(pairs)]


def next_token(operation, page):
    token = page.get(TOKEN_FIELDS[operation], "")
    # SQS models an explicit null on the last page.
    if token is None and operation == "ListQueues":
        return ""
    if not isinstance(token, str) or (token and not token.isprintable()):
        raise MalformedStoreResponse
    if operation == "ListTables" and token and not _matches(token, _TABLE):
        raise MalformedStoreResponse
    return token


def _listing(operation, response):
    token = next_token(operation, response)
    if operation == "ListBuckets":
        status, fields = project_read(operation, response)
        if status != "readable":
            raise MalformedStoreResponse
        return fields
    if operation == "ListTopics":
        rows = [
            {"TopicArn": _matches(_required_mapping(row).get("TopicArn"), _TOPIC_ARN)}
            for row in _list(response.get("Topics"))
        ]
        if any(row["TopicArn"] is None for row in rows):
            raise MalformedStoreResponse
        return {"Topics": rows}
    if operation == "ListTagsOfResource":
        return {"Tags": _tags(_list(response.get("Tags")))}
    member, pattern = (
        ("TableNames", _TABLE) if operation == "ListTables" else ("QueueUrls", _QUEUE_URL)
    )
    # An empty SQS listing can arrive with no QueueUrls member on the wire.
    rows = response.get(member, [] if operation == "ListQueues" and not token else None)
    if any(_matches(value, pattern) is None for value in _list(rows)):
        raise MalformedStoreResponse
    return {member: rows}


def _bucket_encryption(response):
    rules = _required_mapping(response.get("ServerSideEncryptionConfiguration")).get("Rules")
    result = []
    for row in _list(rules):
        row = _required_mapping(row)
        default = _mapping(row.get("ApplyServerSideEncryptionByDefault"))
        result.append(
            _fields(
                Algorithm=_enum(default.get("SSEAlgorithm"), "AES256", "aws:kms", "aws:kms:dsse"),
                KmsKey=_matches(default.get("KMSMasterKeyID"), _KMS),
                BucketKeyEnabled=_boolean(row.get("BucketKeyEnabled")),
            )
        )
    return result


def _scope(rule):
    if "Filter" in rule:
        value = rule["Filter"]
        if not isinstance(value, Mapping):
            return None
        if not value or (set(value) == {"Prefix"} and value["Prefix"] == ""):
            return "whole_bucket"
        return "filtered"
    if "Prefix" not in rule or rule["Prefix"] == "":
        return "whole_bucket"
    return "filtered" if isinstance(rule["Prefix"], str) else None


def _lifecycle(response):
    result = []
    for item in _list(response.get("Rules")):
        rule = _required_mapping(item)
        expiry = _mapping(rule.get("Expiration"))
        older = _mapping(rule.get("NoncurrentVersionExpiration"))
        date = expiry.get("Date")
        result.append(
            _fields(
                Status=_enum(rule.get("Status"), "Enabled", "Disabled"),
                Scope=_scope(rule),
                ExpiryDays=_number(expiry.get("Days")),
                ExpiryDate=date.date().isoformat() if isinstance(date, datetime) else None,
                ExpiredObjectDeleteMarker=_boolean(expiry.get("ExpiredObjectDeleteMarker")),
                NoncurrentDays=_number(older.get("NoncurrentDays")),
                NewerNoncurrentVersions=_number(older.get("NewerNoncurrentVersions")),
            )
        )
    return result


def _bucket(operation, response):
    if operation == LOCATION:
        status, fields = project_read(operation, response)
        if status != "readable":
            raise MalformedStoreResponse
        return fields
    if operation == "GetBucketEncryption":
        return {"Encryption": _bucket_encryption(response)}
    if operation == "GetBucketVersioning":
        return {
            "Versioning": _fields(
                Status=_enum(response.get("Status"), "Enabled", "Suspended"),
                Configured=False if "Status" not in response else None,
                MfaDelete=_enum(response.get("MFADelete"), "Enabled", "Disabled"),
            )
        }
    if operation == "GetObjectLockConfiguration":
        lock = _required_mapping(response.get("ObjectLockConfiguration"))
        retention = _mapping(_mapping(lock.get("Rule")).get("DefaultRetention"))
        return {
            "ObjectLock": _fields(
                Enabled=True if lock.get("ObjectLockEnabled") == "Enabled" else None,
                Mode=_enum(retention.get("Mode"), "GOVERNANCE", "COMPLIANCE"),
                Days=_number(retention.get("Days"), 1),
                Years=_number(retention.get("Years"), 1),
            )
        }
    if operation == "GetBucketLifecycleConfiguration":
        return {"Lifecycle": _lifecycle(response)}
    return {"Tags": _tags(_list(response.get("TagSet")))}


def _table(operation, response):
    if operation == "DescribeTable":
        row = _required_mapping(response.get("Table"))
        encryption = _mapping(row.get("SSEDescription"))
        return _fields(
            TableName=_matches(row.get("TableName"), _TABLE),
            TableArn=_matches(row.get("TableArn"), _TABLE_ARN),
            DeletionProtectionEnabled=_boolean(row.get("DeletionProtectionEnabled")),
            Encryption=_fields(
                Status=_enum(
                    encryption.get("Status"),
                    "ENABLING",
                    "ENABLED",
                    "DISABLING",
                    "DISABLED",
                    "UPDATING",
                ),
                Algorithm=_enum(encryption.get("SSEType"), "AES256", "KMS"),
                KmsKey=_matches(encryption.get("KMSMasterKeyArn"), _KMS),
            )
            if isinstance(row.get("SSEDescription"), Mapping)
            else None,
        )
    if operation == "DescribeContinuousBackups":
        row = _required_mapping(response.get("ContinuousBackupsDescription"))
        pitr = _mapping(row.get("PointInTimeRecoveryDescription"))
        return {
            "Backups": _fields(
                ContinuousStatus=_enum(row.get("ContinuousBackupsStatus"), "ENABLED", "DISABLED"),
                PitrStatus=_enum(pitr.get("PointInTimeRecoveryStatus"), "ENABLED", "DISABLED"),
                RecoveryDays=_number(pitr.get("RecoveryPeriodInDays"), 1, 35),
            )
        }
    row = _required_mapping(response.get("TimeToLiveDescription"))
    return {
        "TTL": _fields(
            Status=_enum(
                row.get("TimeToLiveStatus"), "ENABLING", "ENABLED", "DISABLING", "DISABLED"
            )
        )
    }


def _queue(response):
    attrs = _required_mapping(response.get("Attributes"))
    key = _matches(attrs.get("KmsMasterKeyId"), _KMS)
    managed = _text_bool(attrs.get("SqsManagedSseEnabled"))
    retention = _text_number(attrs.get("MessageRetentionPeriod"), 60, 1209600)
    unencrypted = retention is not None and (
        "KmsMasterKeyId" not in attrs and (managed is False or "SqsManagedSseEnabled" not in attrs)
    )
    return _fields(
        KmsKey=key,
        SqsManagedSseEnabled=managed,
        RetentionSeconds=retention,
        Encrypted=True if key or managed is True else False if unencrypted else None,
    )


def _topic(response):
    attrs = _required_mapping(response.get("Attributes"))
    key = _matches(attrs.get("KmsMasterKeyId"), _KMS)
    policy = attrs.get("ArchivePolicy")
    try:
        archive = _mapping(json.loads(policy)) if isinstance(policy, str) else {}
    except (ValueError, RecursionError):
        archive = {}
    arn = _matches(attrs.get("TopicArn"), _TOPIC_ARN)
    fifo = _text_bool(attrs.get("FifoTopic"))
    days = _text_number(archive.get("MessageRetentionPeriod"), 1, 365)
    return _fields(
        TopicArn=arn,
        KmsKey=key,
        FifoTopic=fifo,
        Encrypted=True if key else False if arn and "KmsMasterKeyId" not in attrs else None,
        ArchiveEnabled=True
        if days is not None
        else False
        if fifo and "ArchivePolicy" not in attrs
        else None,
        ArchiveRetentionDays=days,
    )


def project_settings(operation, response):
    response = _required_mapping(response)
    if "Error" in response:
        raise MalformedStoreResponse
    if operation in TOKEN_FIELDS:
        return _listing(operation, response)
    if operation in _BUCKET_ACTIONS:
        return _bucket(operation, response)
    if operation in _TABLE_ACTIONS:
        return _table(operation, response)
    if operation == "GetQueueAttributes":
        return _queue(response)
    if operation == "GetTopicAttributes":
        return _topic(response)
    if operation == "ListQueueTags":
        return {
            "Tags": _tags(
                {"Key": k, "Value": v}
                for k, v in _required_mapping(response.get("Tags", {})).items()
            )
        }
    return {"Tags": _tags(_list(response.get("Tags")))}


def absent_settings(operation, code, http_status):
    if operation in _ABSENT and http_status == 404 and code == _ABSENT[operation][0]:
        return _ABSENT[operation][1]
    return None


def safe_error(value):
    return (
        value if isinstance(value, str) and value in _ERROR_CODES else "StoreSettingsRequestFailed"
    )


def _params(operation, params):
    if operation in _BUCKET_ACTIONS and operation != "ListBuckets":
        return archive_params(params)
    fields = _fields(
        TableName=_matches(params.get("TableName"), _TABLE),
        ResourceArn=_matches(
            params.get("ResourceArn"),
            _TABLE_ARN if operation == "ListTagsOfResource" else _TOPIC_ARN,
        ),
        TopicArn=_matches(params.get("TopicArn"), _TOPIC_ARN),
        QueueUrl=_matches(params.get("QueueUrl"), _QUEUE_URL),
    )
    if operation == "GetQueueAttributes" and params.get("AttributeNames") == list(QUEUE_ATTRIBUTES):
        fields["AttributeNames"] = list(QUEUE_ATTRIBUTES)
    return fields


def project_archive(operation, *, params, response, error, http_status):
    params = _params(operation, _mapping(params))
    inline = _mapping(_mapping(response).get("Error"))
    if error is not None or "Error" in _mapping(response) or (http_status or 0) >= 400:
        code = safe_error(_mapping(error).get("code") or inline.get("Code"))
        return params, absent_settings(operation, code, http_status), {"code": code}, "error"
    try:
        return params, project_settings(operation, response), None, "success"
    except MalformedStoreResponse:
        return params, None, {"code": "MalformedStoreResponse"}, "error"


# Relational databases, EBS volumes, EFS file systems and AWS Backup.
RDS = "rds_store_settings"
EBS = "ebs_store_settings"
EFS = "efs_store_settings"
BACKUP = "backup_store_settings"
INSTANCE_GROUP = "DBParameterGroupName"
CLUSTER_GROUP = "DBClusterParameterGroupName"
TRANSIT_NAMES = ("rds.force_ssl", "require_secure_transport")


class MalformedStoreSettings(ValueError):
    """The listing cannot be verified in full."""


def pattern(regex):
    compiled = re.compile(regex, re.ASCII)

    def check(value):
        return value if isinstance(value, str) and compiled.fullmatch(value) else None

    return check


def choice(*values):
    return lambda value: value if value in values else None


def boolean(value):
    return value if type(value) is bool else None


def integer(value):
    return value if type(value) is int else None


def timestamp(value):
    return value if isinstance(value, datetime) and value.utcoffset() is not None else None


identifier = pattern(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
arn = pattern(r"arn:[a-z0-9-]+:[a-z0-9-]+:[a-z0-9-]*:(?:[0-9]{12})?:[!-~]{1,2048}")
_uuid = r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
kms = pattern(
    rf"(?:(?:arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{{12}}:)?alias/[A-Za-z0-9/_-]+|"
    rf"(?:arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{{12}}:key/)?(?:{_uuid}|mrk-[a-fA-F0-9]{{32}}))"
)
volume_id = pattern(r"vol-(?:[0-9a-f]{8}|[0-9a-f]{17})")
instance_id = pattern(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")
file_system_id = pattern(r"fs-(?:[0-9a-f]{8}|[0-9a-f]{17})")
backup_status = choice("ENABLED", "DISABLED", "ENABLING", "DISABLING")
apply_status = choice(
    "applying", "failed-to-apply", "in-sync", "pending-reboot", "pending-database-upgrade"
)


def fields(value, schema):
    return {
        name: clean
        for name, check in schema.items()
        if name in value and (clean := check(value[name])) is not None
    }


def structure(**schema):
    def project(value):
        if isinstance(value, Mapping):
            return fields(value, schema)
        return None

    return project


def sequence(check):
    def project(value):
        if isinstance(value, (list, tuple)):
            return [clean for item in value if (clean := check(item)) is not None]
        return None

    return project


def tags(value):
    if not isinstance(value, (list, tuple)):
        return None
    accepted, conflicts = {}, set()
    for tag in value:
        if not isinstance(tag, Mapping):
            continue
        key, val = tag.get("Key"), tag.get("Value")
        if not isinstance(key, str) or not isinstance(val, str):
            continue
        key, val = key.casefold(), val.casefold()
        if key in TAG_KEYS and val in TAG_VALUES:
            if key in accepted and accepted[key] != val:
                conflicts.add(key)
            accepted[key] = val
    return {key: val for key, val in accepted.items() if key not in conflicts}


def transit_value(value):
    if isinstance(value, str) and value.lower() in {"0", "1", "on", "off", "true", "false"}:
        return value.lower()
    return None


_RDS_COMMON = {
    "Engine": identifier,
    "AllocatedStorage": integer,
    "MaxAllocatedStorage": integer,
    "StorageEncrypted": boolean,
    "StorageEncryptionType": choice("none", "sse-kms", "sse-rds"),
    "KmsKeyId": kms,
    "BackupRetentionPeriod": integer,
    "LatestRestorableTime": timestamp,
    "AwsBackupRecoveryPointArn": arn,
    "MultiAZ": boolean,
    "DeletionProtection": boolean,
    "CertificateDetails": structure(CAIdentifier=identifier, ValidTill=timestamp),
}
_INSTANCE = {
    **_RDS_COMMON,
    "DBInstanceIdentifier": identifier,
    "DBInstanceArn": arn,
    "DBClusterIdentifier": identifier,
    "CACertificateIdentifier": identifier,
    "DBParameterGroups": sequence(
        structure(DBParameterGroupName=identifier, ParameterApplyStatus=apply_status)
    ),
}
_CLUSTER = {
    **_RDS_COMMON,
    "DBClusterIdentifier": identifier,
    "DBClusterArn": arn,
    "DBClusterParameterGroup": identifier,
    "DBClusterMembers": sequence(
        structure(DBInstanceIdentifier=identifier, DBClusterParameterGroupStatus=apply_status)
    ),
    "EarliestRestorableTime": timestamp,
    "EarliestBacktrackTime": timestamp,
    "BacktrackWindow": integer,
}
_PARAMETER = {"ParameterName": identifier, "ParameterValue": transit_value}
_SSE = choice("sse-ebs", "sse-kms", "none")
_VOLUME = {
    "VolumeId": volume_id,
    "VolumeArn": arn,
    "Size": integer,
    "Encrypted": boolean,
    "KmsKeyId": kms,
    "SseType": _SSE,
    "Attachments": sequence(
        structure(
            InstanceId=instance_id,
            DeleteOnTermination=boolean,
            State=choice("attaching", "attached", "detaching", "detached", "busy"),
        )
    ),
    "Tags": tags,
}
_FILE_SYSTEM = {
    "FileSystemId": file_system_id,
    "FileSystemArn": arn,
    "Encrypted": boolean,
    "KmsKeyId": kms,
    "AvailabilityZoneName": identifier,
    "SizeInBytes": structure(Value=integer),
    "Tags": tags,
}
_PLAN = {
    "BackupPlanId": identifier,
    "BackupPlanArn": arn,
    "VersionId": identifier,
    "LastExecutionDate": timestamp,
}
_LIFECYCLE = structure(
    DeleteAfterDays=integer,
    MoveToColdStorageAfterDays=integer,
    OptInToArchiveForSupportedResources=boolean,
    DeleteAfterEvent=choice("DELETE_AFTER_COPY"),
)
_RULE = {
    "TargetBackupVaultName": identifier,
    "TargetLogicallyAirGappedBackupVaultArn": arn,
    "EnableContinuousBackup": boolean,
    "Lifecycle": _LIFECYCLE,
    "CopyActions": sequence(structure(DestinationBackupVaultArn=arn, Lifecycle=_LIFECYCLE)),
}
_VAULT = {
    "BackupVaultArn": arn,
    "BackupVaultName": identifier,
    "VaultType": choice(
        "BACKUP_VAULT", "LOGICALLY_AIR_GAPPED_BACKUP_VAULT", "RESTORE_ACCESS_BACKUP_VAULT"
    ),
    "VaultState": choice("CREATING", "AVAILABLE", "FAILED"),
    "EncryptionKeyArn": kms,
    "EncryptionKeyType": choice("AWS_OWNED_KMS_KEY", "CUSTOMER_MANAGED_KMS_KEY"),
    "NumberOfRecoveryPoints": integer,
    "Locked": boolean,
    "MinRetentionDays": integer,
    "MaxRetentionDays": integer,
    "LockDate": timestamp,
}
_PROTECTED = {
    "ResourceArn": arn,
    "ResourceType": identifier,
    "LastBackupTime": timestamp,
    "LastBackupVaultArn": arn,
    "LastRecoveryPointArn": arn,
}

# Operation -> response member, continuation token, primary identifier, field schema.
LISTS = {
    "DescribeDBInstances": ("DBInstances", "Marker", "DBInstanceIdentifier", _INSTANCE),
    "DescribeDBClusters": ("DBClusters", "Marker", "DBClusterIdentifier", _CLUSTER),
    "DescribeDBParameters": ("Parameters", "Marker", "ParameterName", _PARAMETER),
    "DescribeDBClusterParameters": ("Parameters", "Marker", "ParameterName", _PARAMETER),
    "DescribeVolumes": ("Volumes", "NextToken", "VolumeId", _VOLUME),
    "DescribeFileSystems": ("FileSystems", "NextMarker", "FileSystemId", _FILE_SYSTEM),
    "ListBackupPlans": ("BackupPlansList", "NextToken", "BackupPlanId", _PLAN),
    "ListBackupVaults": ("BackupVaultList", "NextToken", "BackupVaultArn", _VAULT),
    "ListProtectedResources": ("Results", "NextToken", "ResourceArn", _PROTECTED),
}
REGIONAL_OPERATIONS = {
    (RDS, "rds", "DescribeDBInstances"),
    (RDS, "rds", "DescribeDBClusters"),
    (RDS, "rds", "DescribeDBParameters"),
    (RDS, "rds", "DescribeDBClusterParameters"),
    (EBS, "ec2", "DescribeVolumes"),
    (EBS, "ec2", "GetEbsEncryptionByDefault"),
    (EBS, "ec2", "GetEbsDefaultKmsKeyId"),
    (EFS, "efs", "DescribeFileSystems"),
    (EFS, "efs", "DescribeBackupPolicy"),
    (BACKUP, "backup", "ListBackupPlans"),
    (BACKUP, "backup", "GetBackupPlan"),
    (BACKUP, "backup", "ListBackupVaults"),
    (BACKUP, "backup", "ListProtectedResources"),
}
_REQUEST_FIELDS = {
    "DescribeDBParameters": {INSTANCE_GROUP: identifier},
    "DescribeDBClusterParameters": {CLUSTER_GROUP: identifier},
    "DescribeBackupPolicy": {"FileSystemId": file_system_id},
    "GetBackupPlan": {"BackupPlanId": identifier, "VersionId": identifier},
}

_REGIONAL_ERROR_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "AuthorizationError",
        "OptInRequired",
        "SubscriptionRequiredException",
        "Throttling",
        "ThrottlingException",
        "PolicyNotFound",
        "FileSystemNotFound",
        "DBParameterGroupNotFound",
        "DBParameterGroupNotFoundFault",
        "DBClusterParameterGroupNotFound",
        "DBClusterParameterGroupNotFoundFault",
        "ResourceNotFoundException",
        "ServiceUnavailableException",
        "MalformedStoreSettings",
        "StoreSettingsPrerequisiteUnavailable",
    }
)


def safe_error_code(code):
    return (
        code
        if isinstance(code, str) and code in _REGIONAL_ERROR_CODES
        else "StoreSettingsRequestFailed"
    )


def _rows(value):
    if not isinstance(value, (list, tuple)) or any(not isinstance(row, Mapping) for row in value):
        raise MalformedStoreSettings
    return value


def project_regional_read(operation, response, params=None):
    if not isinstance(response, Mapping) or "Error" in response:
        raise MalformedStoreSettings
    if operation in LISTS:
        member, token_key, id_key, schema = LISTS[operation]
        if token_key in response and (
            not isinstance(response[token_key], str) or not response[token_key]
        ):
            raise MalformedStoreSettings
        rows = []
        for row in _rows(response.get(member)):
            if schema[id_key](row.get(id_key)) is None:
                raise MalformedStoreSettings
            if id_key == "ParameterName" and row[id_key] not in TRANSIT_NAMES:
                continue
            # These distinct engines can appear in the RDS listing but aren't RDS stores.
            if schema in (_INSTANCE, _CLUSTER) and row.get("Engine") in ("neptune", "docdb"):
                continue
            clean = fields(row, schema)
            if schema in (_INSTANCE, _CLUSTER) and (hints := tags(row.get("TagList"))) is not None:
                clean["Tags"] = hints
            rows.append(clean)
        return {member: rows}
    if operation == "GetEbsEncryptionByDefault":
        return fields(response, {"EbsEncryptionByDefault": boolean, "SseType": _SSE})
    if operation == "GetEbsDefaultKmsKeyId":
        return fields(response, {"KmsKeyId": kms})
    if operation == "DescribeBackupPolicy":
        policy = response.get("BackupPolicy")
        if not isinstance(policy, Mapping):
            raise MalformedStoreSettings
        return {"BackupPolicy": fields(policy, {"Status": backup_status})}
    if operation == "GetBackupPlan":
        clean = fields(response, _PLAN)
        if (
            not params
            or not params.get("BackupPlanId")
            or any(clean.get(key) != value for key, value in params.items())
        ):
            raise MalformedStoreSettings
        plan = response.get("BackupPlan")
        if not isinstance(plan, Mapping):
            raise MalformedStoreSettings
        clean["Rules"] = [fields(row, _RULE) for row in _rows(plan.get("Rules"))]
        return clean
    raise MalformedStoreSettings


def project_regional_archive(operation, *, params, response, error, http_status):
    params = fields(params or {}, _REQUEST_FIELDS.get(operation, {}))
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": safe_error_code(code)}, "error"
    try:
        clean = project_regional_read(operation, response, params)
    except MalformedStoreSettings:
        return params, None, None, "partial"
    return params, clean, None, "success"
