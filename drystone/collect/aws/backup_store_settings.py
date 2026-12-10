"""Read active AWS Backup plans, vaults and last protected resources."""

from drystone.audit.store_settings_archive import BACKUP, project_regional_read
from drystone.collect.aws._store_settings import collect_entry, listing, regional_client
from drystone.collect.base import Collector

PLANS = "backup/plans"
VAULTS = "backup/vaults"
PROTECTED_RESOURCES = "backup/protected_resources"


def _plans(get_client):
    client = get_client()
    pages = client.get_paginator("list_backup_plans").paginate(IncludeDeleted=False)
    rows = listing("ListBackupPlans", pages)
    for row in rows:
        params = {name: row[name] for name in ("BackupPlanId", "VersionId") if name in row}
        detail = client.get_backup_plan(**params)
        row.update(project_regional_read("GetBackupPlan", detail, params))
    return rows


def _vaults(get_client):
    client = get_client()
    return listing("ListBackupVaults", client.get_paginator("list_backup_vaults").paginate())


def _protected_resources(get_client):
    client = get_client()
    pages = client.get_paginator("list_protected_resources").paginate()
    return listing("ListProtectedResources", pages)


class BackupStoreSettingsCollector(Collector):
    service = BACKUP
    produces = {
        PLANS: ("backup:ListBackupPlans", "backup:GetBackupPlan"),
        VAULTS: ("backup:ListBackupVaults",),
        PROTECTED_RESOURCES: ("backup:ListProtectedResources",),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            get_client = regional_client(ctx, "backup", region)
            yield collect_entry(ctx, region, PLANS, self.produces[PLANS], _plans, get_client)
            yield collect_entry(ctx, region, VAULTS, self.produces[VAULTS], _vaults, get_client)
            yield collect_entry(
                ctx,
                region,
                PROTECTED_RESOURCES,
                self.produces[PROTECTED_RESOURCES],
                _protected_resources,
                get_client,
            )
