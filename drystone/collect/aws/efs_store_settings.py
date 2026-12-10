"""Read file system settings and automatic-backup policy, not file data."""

from botocore.exceptions import ClientError

from drystone.audit.store_settings_archive import EFS, project_regional_read
from drystone.collect.aws._store_settings import collect_entry, listing
from drystone.collect.base import Collector
from drystone.collect.errors import error_code

FILE_SYSTEM_SETTINGS = "efs/file_system_settings"


def _file_systems(ctx, region):
    client = ctx.client("efs", region)
    pages = client.get_paginator("describe_file_systems").paginate()
    rows = listing("DescribeFileSystems", pages)
    for row in rows:
        try:
            policy = client.describe_backup_policy(FileSystemId=row["FileSystemId"])
        except ClientError as exc:
            if error_code(exc) != "PolicyNotFound":
                raise
            row["BackupPolicy"] = {"Status": "NOT_CONFIGURED"}
        else:
            row.update(project_regional_read("DescribeBackupPolicy", policy))
    return rows


class EfsStoreSettingsCollector(Collector):
    service = EFS
    produces = {
        FILE_SYSTEM_SETTINGS: (
            "elasticfilesystem:DescribeFileSystems",
            "elasticfilesystem:DescribeBackupPolicy",
        ),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            yield collect_entry(
                ctx,
                region,
                FILE_SYSTEM_SETTINGS,
                self.produces[FILE_SYSTEM_SETTINGS],
                _file_systems,
                ctx,
                region,
            )
