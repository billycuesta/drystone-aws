"""Read RDS storage, recovery, certificates and transit parameters in one pass."""

from drystone.audit.store_settings_archive import CLUSTER_GROUP, INSTANCE_GROUP, RDS, TRANSIT_NAMES
from drystone.collect.aws._store_settings import collect_entry, listing, regional_client
from drystone.collect.base import Collector
from drystone.core.evidence import CollectionStatus

INSTANCE_SETTINGS = "rds/instance_settings"
CLUSTER_SETTINGS = "rds/cluster_settings"
TRANSIT_PARAMETERS = "rds/transit_parameters"


class StoreSettingsPrerequisiteUnavailable(ValueError):
    """The complete set of in-use parameter groups could not be enumerated."""


def _instances(get_client):
    client = get_client()
    return listing("DescribeDBInstances", client.get_paginator("describe_db_instances").paginate())


def _clusters(get_client):
    client = get_client()
    return listing("DescribeDBClusters", client.get_paginator("describe_db_clusters").paginate())


def _transit(get_client, instances, clusters):
    if any(entry.status is not CollectionStatus.collected for entry in (instances, clusters)):
        raise StoreSettingsPrerequisiteUnavailable
    instance_groups = {
        group[INSTANCE_GROUP]
        for row in instances.data
        for group in row.get("DBParameterGroups", ())
        if INSTANCE_GROUP in group
    }
    cluster_groups = {
        row["DBClusterParameterGroup"] for row in clusters.data if "DBClusterParameterGroup" in row
    }
    if not (instance_groups or cluster_groups):
        return []
    client = get_client()
    filters = [{"Name": "parameter-name", "Values": list(TRANSIT_NAMES)}]
    result = []
    for group in sorted(instance_groups):
        pages = client.get_paginator("describe_db_parameters").paginate(
            DBParameterGroupName=group, Filters=filters
        )
        result.append({INSTANCE_GROUP: group, "Parameters": listing("DescribeDBParameters", pages)})
    for group in sorted(cluster_groups):
        pages = client.get_paginator("describe_db_cluster_parameters").paginate(
            DBClusterParameterGroupName=group, Filters=filters
        )
        result.append(
            {CLUSTER_GROUP: group, "Parameters": listing("DescribeDBClusterParameters", pages)}
        )
    return result


class RdsStoreSettingsCollector(Collector):
    service = RDS
    produces = {
        INSTANCE_SETTINGS: ("rds:DescribeDBInstances",),
        CLUSTER_SETTINGS: ("rds:DescribeDBClusters",),
        TRANSIT_PARAMETERS: (
            "rds:DescribeDBInstances",
            "rds:DescribeDBClusters",
            "rds:DescribeDBParameters",
            "rds:DescribeDBClusterParameters",
        ),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            get_client = regional_client(ctx, "rds", region)
            instances = collect_entry(
                ctx,
                region,
                INSTANCE_SETTINGS,
                self.produces[INSTANCE_SETTINGS],
                _instances,
                get_client,
            )
            clusters = collect_entry(
                ctx,
                region,
                CLUSTER_SETTINGS,
                self.produces[CLUSTER_SETTINGS],
                _clusters,
                get_client,
            )
            yield instances
            yield clusters
            yield collect_entry(
                ctx,
                region,
                TRANSIT_PARAMETERS,
                self.produces[TRANSIT_PARAMETERS],
                _transit,
                get_client,
                instances,
                clusters,
            )
