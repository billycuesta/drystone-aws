"""Collect regional RDS and EKS access settings without reading credentials."""

from drystone.audit.managed_exposure_archive import (
    COLLECTOR,
    DESCRIBE_CLUSTER,
    EKS,
    INSTANCES,
    LIST_CLUSTERS,
    RDS,
    project_read,
)
from drystone.collect.aws.network_connections import child, entry
from drystone.collect.base import Collector


def _instances(ctx, region):
    client = ctx.client("rds", region)
    rows = []
    for page in client.get_paginator("describe_db_instances").paginate():
        rows.extend(project_read("rds", INSTANCES, page)[1])
    return rows


def _cluster(client, name):
    _, cluster = project_read(
        "eks", DESCRIBE_CLUSTER, client.describe_cluster(name=name), name=name
    )
    return cluster["resourcesVpcConfig"], "collected"


def _clusters(ctx, region):
    client = ctx.client("eks", region)
    names = []
    for page in client.get_paginator("list_clusters").paginate():
        names.extend(project_read("eks", LIST_CLUSTERS, page)[1])
    rows = []
    for name in sorted(set(names)):
        row = {"name": name}
        child(row, "resourcesVpcConfig", _cluster, client, name)
        rows.append(row)
    return rows


class ManagedExposureCollector(Collector):
    service = COLLECTOR
    produces = {
        RDS: ("rds:DescribeDBInstances",),
        EKS: ("eks:ListClusters", "eks:DescribeCluster"),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(ctx, region, RDS, self.produces[RDS], _instances, ctx, region)
            yield entry(ctx, region, EKS, self.produces[EKS], _clusters, ctx, region)
