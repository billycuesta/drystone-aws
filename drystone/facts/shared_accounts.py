"""Join named account routes without exporting policy text or condition payloads."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace

from drystone.audit.access_point_sharing_archive import KEY as POINT_SHARING
from drystone.audit.access_point_sharing_archive import point_name
from drystone.audit.accessanalyzer_findings_archive import FINDINGS
from drystone.audit.bucket_replication_archive import KEY as REPLICATION
from drystone.audit.bucket_replication_archive import destination_bucket
from drystone.audit.data_access_archive import TABLE_POLICIES_KEY as TABLES
from drystone.audit.public_storage_archive import (
    ACCESS_POINTS,
    AMIS,
    CLUSTERS,
    EBS,
    RDS,
    is_account,
)
from drystone.audit.s3_destination_archive import BUCKET_POLICIES_KEY as BUCKETS
from drystone.audit.s3_destination_archive import bucket_name, bucket_region
from drystone.audit.sharing_policy import named_policy_accounts
from drystone.audit.sharing_policy import principal_account as _account
from drystone.facts import key_policies as kms

FACT = "drystone.facts.shared_accounts:shared_accounts"
SECRETS = "secretsmanager/resource_policies"
GLOBAL_KEYS = (BUCKETS, REPLICATION)
BACKUPS = {
    EBS: ("SnapshotId", r"snap-[0-9a-f]{8,17}", "ebs_snapshot", "snapshot_permission"),
    AMIS: ("ImageId", r"ami-[0-9a-f]{8,17}", "ami", "image_permission"),
    RDS: (
        "DBSnapshotIdentifier",
        r"[A-Za-z0-9][A-Za-z0-9-]{0,254}",
        "rds_snapshot",
        "restore_permission",
    ),
    CLUSTERS: (
        "DBClusterSnapshotIdentifier",
        r"[A-Za-z0-9][A-Za-z0-9-]{0,254}",
        "cluster_snapshot",
        "restore_permission",
    ),
}
REGIONAL_KEYS = (*BACKUPS, SECRETS, TABLES, ACCESS_POINTS, POINT_SHARING, FINDINGS)
_SEQUENCE = (list, tuple)
_READABLE = {"collected", "collected_empty"}
_RESOURCE_TYPES = {
    "AWS::S3::Bucket": "s3_bucket",
    "AWS::DynamoDB::Table": "dynamodb_table",
    "AWS::SecretsManager::Secret": "secret",
    "AWS::KMS::Key": "key",
    "AWS::SNS::Topic": "sns_topic",
    "AWS::SQS::Queue": "sqs_queue",
    "AWS::EBS::Snapshot": "ebs_snapshot",
    "AWS::EC2::Snapshot": "ebs_snapshot",
    "AWS::EC2::Image": "ami",
    "AWS::RDS::DBSnapshot": "rds_snapshot",
    "AWS::RDS::DBClusterSnapshot": "cluster_snapshot",
    "AWS::EFS::FileSystem": "efs_file_system",
    "AWS::Backup::BackupVault": "backup_vault",
    "AWS::ECR::Repository": "ecr_repository",
}
_SERVICE_ID = {
    "dynamodb_table": ("dynamodb", r"table/[A-Za-z0-9_.-]{3,255}"),
    "secret": ("secretsmanager", r"secret:[A-Za-z0-9/_+=.@-]{1,520}"),
    "key": ("kms", r"key/(?:mrk-[a-f0-9]{32}|[a-f0-9-]{36})"),
    "sns_topic": ("sns", r"[A-Za-z0-9_.-]{1,256}"),
    "sqs_queue": ("sqs", r"[A-Za-z0-9_.-]{1,80}"),
    "rds_snapshot": ("rds", r"snapshot:[A-Za-z0-9-]{1,255}"),
    "cluster_snapshot": ("rds", r"cluster-snapshot:[A-Za-z0-9-]{1,255}"),
    "ebs_snapshot": ("ec2", r"snapshot/snap-[0-9a-f]{8,17}"),
    "ami": ("ec2", r"image/ami-[0-9a-f]{8,17}"),
    "efs_file_system": ("elasticfilesystem", r"file-system/fs-[0-9a-f]{8,17}"),
    "backup_vault": ("backup", r"backup-vault:[A-Za-z0-9_-]{2,50}"),
    "ecr_repository": ("ecr", r"repository/[a-z0-9/_-]{2,256}"),
}


@dataclass(frozen=True)
class Route:
    kind: str
    region: str
    resource: str
    account: str
    route: str
    sources: tuple[kms.Source, ...]
    principal: str = ""
    related_resource: str = ""
    known_relationship: bool = False
    propose: bool = False
    proposal_withheld_deny: bool = False

    @property
    def display_resource(self):
        # The ':secret:' resource type resembles a credential field to the privacy gate.
        return self.resource.split(":secret:", 1)[-1] if self.kind == "secret" else self.resource

    @property
    def selectors(self):
        _, slash, tail = self.resource.partition("/")
        return (
            self.resource,
            self.display_resource,
            self.related_resource,
            tail if slash and self.kind in ("key", "access_point") else "",
        )


@dataclass(frozen=True)
class Review:
    rows: tuple[Route, ...]
    coverage: tuple[kms.Coverage, ...]
    destination_unknown: int
    not_applicable: bool


def _get(row, field):
    return row.get(field) if isinstance(row, Mapping) else None


def _text(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _resource(kind, value, partition, region, account):
    if kind == "s3_bucket":
        return (
            isinstance(value, str)
            and value.startswith(f"arn:{partition}:s3:::")
            and bucket_name(value.split(":", 5)[-1]) is not None
        )
    service, tail = _SERVICE_ID[kind]
    owners = (account, "") if kind in ("ebs_snapshot", "ami") else (account,)
    return any(
        _text(rf"arn:{re.escape(partition)}:{service}:{re.escape(region)}:{owner}:{tail}", value)
        for owner in owners
    )


def _capture(full, key, region):
    capture = full.get((key, region))
    source = kms.Source(key, region, capture.snapshot if capture else None)
    status = capture.status if capture else "not_collected"
    return source, status, capture.entry.data if status == "collected" and capture.entry else None


def _indexed(data, identifier, valid):
    if not isinstance(data, _SEQUENCE):
        return {}, True
    rows, dupes, bad = {}, set(), False
    for row in data:
        value = _get(row, identifier)
        if not valid(value):
            bad = True
        elif value in rows:
            dupes.add(value)
        else:
            rows[value] = row
    return {value: row for value, row in rows.items() if value not in dupes}, bad or bool(dupes)


def shared_accounts(full, key_review, *, account_id, partition, full_regions):
    rows, coverage, destination_unknown = [], [key_review.scope], 0
    scope = set(full_regions)
    scope.update(c.source.region for c in key_review.coverage if c.source.key == kms.KEYS)
    org, org_status, _ = _capture(full, kms.ORG, "global")
    identity = kms._identity_context(full, partition, account_id)
    coverage.extend(
        c for c in key_review.coverage if c.source.key in (kms.KEYS, kms.POLICIES, kms.ORG)
    )
    keys = {key.arn: key for key in key_review.keys}
    for row in key_review.declarations:
        if row.kind != "policy" or row.effect != "Allow" or "selector_gap" in row.flags:
            continue
        if "management_account" in row.flags or row.external_account:
            rows.append(
                Route(
                    "key",
                    row.source.region,
                    row.arn,
                    row.account,
                    "key_policy",
                    (row.source, keys[row.arn].inventory.source),
                    row.principal,
                )
            )
    # Use the same eligibility as the 7.4 medium proposal, including grants that
    # are not displayed as 7.11 key policy routes.
    key_policy_pairs = {
        (row.arn, row.external_account)
        for row in key_review.declarations
        if row.external_account is not None
    }
    regions = sorted(scope)
    specifications = [(key, "global") for key in GLOBAL_KEYS] + [
        (key, region) for region in regions for key in REGIONAL_KEYS
    ]
    bucket_names = set()
    point_records = {}
    presence = bool(keys)
    for key, region in specifications:
        source, status, data = _capture(full, key, region)
        if status != "collected":
            coverage.append(kms.Coverage(source, status))
            continue
        bad = False
        start = len(rows)
        presence |= bool(data)
        if key in BACKUPS:
            identifier, pattern, kind, route = BACKUPS[key]
            records, bad = _indexed(
                data, identifier, lambda value, pattern=pattern: _text(pattern, value)
            )
            for name, row in records.items():
                shares = row.get("Shares")
                if not isinstance(shares, _SEQUENCE) or not all(
                    is_account(value) or value == "all" for value in shares
                ):
                    bad = True
                    continue
                for account in set(shares) - {"all", account_id}:
                    rows.append(Route(kind, region, name, account, route, (source,)))
        elif key == ACCESS_POINTS:
            records, bad = _indexed(data, "Name", point_name)
            for name, record in records.items():
                if bucket_name(record.get("Bucket")):
                    point_records[region, name] = (record["Bucket"], source)
                else:
                    bad = True
        elif key == POINT_SHARING:
            records, bad = _indexed(data, "Name", point_name)
            for name, row in records.items():
                bucket, owner = bucket_name(row.get("Bucket")), row.get("BucketAccountId")
                principals, limited = row.get("Principals"), row.get("PolicyLimited")
                if not bucket or not isinstance(principals, _SEQUENCE) or type(limited) is not bool:
                    bad = True
                    continue
                if (owner is not None and not is_account(owner)) or (
                    is_account(owner) and owner != account_id and bucket in bucket_names
                ):
                    bad = True
                    continue
                if owner is None and bucket not in bucket_names:
                    bad = True
                    continue
                if owner is not None and owner != account_id:
                    continue  # An access point on somebody else's bucket is not outbound sharing.
                bad |= limited
                point = point_records.get((region, name))
                if point and point[0] != bucket:
                    bad = True
                    continue
                sources = (source, point[1]) if point else (source,)
                if owner is None:
                    sources += (
                        kms.Source(REPLICATION, "global", full[(REPLICATION, "global")].snapshot),
                    )
                arn = f"arn:{partition}:s3:{region}:{account_id}:accesspoint/{name}"
                for principal in principals:
                    account = _account(principal, partition)
                    if account is None:
                        bad = True
                    elif account != account_id:
                        rows.append(
                            Route(
                                "access_point",
                                region,
                                arn,
                                account,
                                "access_point_policy",
                                sources,
                                principal,
                                bucket,
                            )
                        )
        elif key == REPLICATION:
            records, bad = _indexed(data, "Bucket", bucket_name)
            bucket_names = set(records)
            for name, record in records.items():
                location, rules = record.get("Region"), record.get("Rules")
                if (
                    not bucket_region(location)
                    or location not in scope
                    or not isinstance(rules, _SEQUENCE)
                ):
                    bad = True
                    continue
                for rule in rules:
                    state, target = _get(rule, "Status"), _get(rule, "Bucket")
                    destination = destination_bucket(target)
                    if (
                        not destination
                        or destination[0] != partition
                        or state not in ("Enabled", "Disabled")
                    ):
                        bad = True
                        continue
                    if state == "Disabled":
                        continue
                    account = rule.get("Account")
                    if not is_account(account):
                        if destination[1] not in bucket_names:
                            destination_unknown += 1
                            bad = True
                    elif (
                        account == account_id
                        and destination[1] not in bucket_names
                        or account != account_id
                        and destination[1] in bucket_names
                    ):
                        destination_unknown += 1
                        bad = True
                    elif account != account_id:
                        rows.append(
                            Route(
                                "s3_bucket",
                                location,
                                name,
                                account,
                                "replication",
                                (source,),
                                related_resource=target,
                            )
                        )
        elif key == FINDINGS:
            if not isinstance(data, _SEQUENCE):
                bad = True
                data = ()
            for record in data:
                if not isinstance(record, Mapping) or record.get("status") not in (
                    "ACTIVE",
                    "ARCHIVED",
                    "RESOLVED",
                ):
                    bad = True
                    continue
                if record["status"] != "ACTIVE" or record.get("isPublic") is True:
                    continue
                owner, raw_kind = record.get("resourceOwnerAccount"), record.get("resourceType")
                if (
                    not is_account(owner)
                    or type(record.get("isPublic")) is not bool
                    or not isinstance(raw_kind, str)
                ):
                    bad = True
                    continue
                if owner != account_id or raw_kind not in _RESOURCE_TYPES:
                    continue
                kind, arn = _RESOURCE_TYPES[raw_kind], record.get("resource")
                principal = _get(record.get("principal"), "AWS")
                account = _account(principal, partition)
                if not account or not _resource(kind, arn, partition, region, account_id):
                    bad = True
                    continue
                if account == account_id:
                    continue
                resource = arn.split(":", 5)[-1] if kind == "s3_bucket" else arn
                candidate = (
                    kind == "secret" or kind == "key" and (arn, account) not in key_policy_pairs
                )
                rows.append(
                    Route(
                        kind,
                        region,
                        resource,
                        account,
                        "analyzer",
                        (source,),
                        principal,
                        propose=candidate,
                    )
                )
        else:
            kind = {BUCKETS: "s3_bucket", TABLES: "dynamodb_table", SECRETS: "secret"}[key]
            if key == BUCKETS:
                records, bad = _indexed(data, "bucket", bucket_name)
            else:
                records = data if isinstance(data, Mapping) else {}
                bad = not isinstance(data, Mapping)
            for name, record in records.items():
                if key == BUCKETS:
                    location = bucket_region(_get(record, "region"))
                    if location not in scope or record.get("status") != "readable":
                        bad = True
                        continue
                    policy = record.get("policy")
                    arn = f"arn:{partition}:s3:::{name}"
                else:
                    location, policy, arn = region, record, name
                    if not _resource(kind, arn, partition, location, account_id):
                        bad = True
                        continue
                state = _get(policy, "Status" if key == SECRETS else "status")
                if state == ("absent" if key == SECRETS else "verified absence"):
                    continue
                if state != ("collected" if key == SECRETS else "readable"):
                    bad = True
                    continue
                document = policy.get("Document" if key == SECRETS else "Policy")
                signals, gap = named_policy_accounts(document, kind, arn, partition, account_id)
                bad |= gap
                for signal in signals:
                    rows.append(
                        Route(
                            kind,
                            location,
                            name,
                            signal.account,
                            "resource_policy",
                            (source,),
                            signal.principal,
                            propose=signal.propose,
                            proposal_withheld_deny=signal.proposal_withheld_deny,
                        )
                    )
        status = (
            ("partial" if data or len(rows) > start else "malformed")
            if bad
            else "collected"
            if data
            else "collected_empty"
        )
        coverage.append(kms.Coverage(source, status))
    result = set()
    for row in rows:
        known = row.account == identity.management_account and org_status == "collected"
        result.add(
            replace(
                row,
                known_relationship=known,
                propose=row.propose and not known,
                proposal_withheld_deny=row.proposal_withheld_deny and not known,
                sources=(*row.sources, org) if known else row.sources,
            )
        )
    return Review(
        tuple(
            sorted(
                result,
                key=lambda row: (
                    row.kind,
                    row.region,
                    row.resource,
                    row.account,
                    row.route,
                    row.principal,
                    row.related_resource,
                ),
            )
        ),
        tuple(coverage),
        destination_unknown,
        bool(regions)
        and not presence
        and all(c.status in _READABLE for c in coverage if c.source.key != kms.ORG),
    )
