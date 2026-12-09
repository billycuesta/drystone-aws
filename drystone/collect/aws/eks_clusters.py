"""Read version and control-plane logging across all confirmed EKS regions."""

from drystone.audit.eks_clusters_archive import (
    COLLECTOR,
    DESCRIBE_CLUSTER,
    KEY,
    LIST_CLUSTERS,
    project_read,
)
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.collect.aws.network_connections import entry
from drystone.collect.base import Collector


def _clusters(ctx, region):
    client = ctx.client("eks", region)
    names, tokens = set(), set()
    for page in client.get_paginator("list_clusters").paginate():
        names.update(project_read(LIST_CLUSTERS, page)[1])
        if token := page.get("nextToken"):
            if token in tokens:
                raise MalformedNetworkListing
            tokens.add(token)
    return [
        project_read(DESCRIBE_CLUSTER, client.describe_cluster(name=name), name=name)[1]
        for name in sorted(names)
    ]


class EksClustersCollector(Collector):
    service = COLLECTOR
    produces = {KEY: ("eks:ListClusters", "eks:DescribeCluster")}

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(ctx, region, KEY, self.produces[KEY], _clusters, ctx, region)
