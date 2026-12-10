"""Read EBS volume configuration and the two regional default settings."""

from drystone.audit.store_settings_archive import EBS, project_regional_read
from drystone.collect.aws._store_settings import collect_entry, listing, regional_client
from drystone.collect.base import Collector

VOLUME_SETTINGS = "ec2/volume_settings"
ENCRYPTION_DEFAULTS = "ec2/volume_encryption_defaults"


def _volumes(get_client):
    client = get_client()
    pages = client.get_paginator("describe_volumes").paginate(PaginationConfig={"PageSize": 500})
    return listing("DescribeVolumes", pages)


def _defaults(get_client):
    client = get_client()
    try:
        enabled = project_regional_read(
            "GetEbsEncryptionByDefault", client.get_ebs_encryption_by_default()
        )
    finally:
        key = project_regional_read("GetEbsDefaultKmsKeyId", client.get_ebs_default_kms_key_id())
    return enabled | key


class EbsStoreSettingsCollector(Collector):
    service = EBS
    produces = {
        VOLUME_SETTINGS: ("ec2:DescribeVolumes",),
        ENCRYPTION_DEFAULTS: ("ec2:GetEbsEncryptionByDefault", "ec2:GetEbsDefaultKmsKeyId"),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            get_client = regional_client(ctx, "ec2", region)
            yield collect_entry(
                ctx, region, VOLUME_SETTINGS, self.produces[VOLUME_SETTINGS], _volumes, get_client
            )
            yield collect_entry(
                ctx,
                region,
                ENCRYPTION_DEFAULTS,
                self.produces[ENCRYPTION_DEFAULTS],
                _defaults,
                get_client,
            )
