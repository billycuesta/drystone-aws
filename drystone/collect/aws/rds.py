"""Independently describe regional RDS IAM database authentication flags."""

from drystone.audit.data_access_archive import (
    CLUSTER_AUTH_KEY,
    CLUSTERS,
    INSTANCE_AUTH_KEY,
    INSTANCES,
)
from drystone.collect.aws._data_access import projected_listing
from drystone.collect.base import Collector


class RdsIamAuthenticationCollector(Collector):
    service = "rds"
    produces = {
        INSTANCE_AUTH_KEY: ("rds:DescribeDBInstances",),
        CLUSTER_AUTH_KEY: ("rds:DescribeDBClusters",),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            client = ctx.client(self.service, region)
            yield projected_listing(
                ctx,
                key=INSTANCE_AUTH_KEY,
                region=region,
                service=self.service,
                operation=INSTANCES,
                pages=client.get_paginator("describe_db_instances").paginate(),
            )
            yield projected_listing(
                ctx,
                key=CLUSTER_AUTH_KEY,
                region=region,
                service=self.service,
                operation=CLUSTERS,
                pages=client.get_paginator("describe_db_clusters").paginate(),
            )
