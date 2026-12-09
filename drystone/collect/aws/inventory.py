"""Read-only, per-resource inventory before the full regional snapshot."""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from drystone.audit.instance_access_archive import key_name
from drystone.collect.base import (
    GLOBAL_REGION,
    CollectionContext,
    Collector,
    ProgressCallback,
    _build_entry,
    _failure_entry,
    collect_call,
    collect_paginated,
    collect_paginated_multi,
    run_collectors,
)
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.inventory import InventoryProposal, propose_inventory

_FUNCTION_IDENTIFIERS = ("FunctionName", "FunctionArn", "Role")

# Key -> (service, operation, result key, identifying fields). Every resource type
# is independent so denied services cannot turn other counts into false zeroes.
REGIONAL_TYPES = {
    "inventory/ec2_instances": ("ec2", "describe_instances", "Reservations", ("InstanceId",)),
    "inventory/ec2_vpcs": ("ec2", "describe_vpcs", "Vpcs", ("VpcId", "IsDefault")),
    "inventory/ec2_subnets": (
        "ec2",
        "describe_subnets",
        "Subnets",
        ("SubnetId", "VpcId", "DefaultForAz"),
    ),
    "inventory/ec2_security_groups": (
        "ec2",
        "describe_security_groups",
        "SecurityGroups",
        ("GroupId", "GroupName", "VpcId"),
    ),
    "inventory/ec2_network_acls": (
        "ec2",
        "describe_network_acls",
        "NetworkAcls",
        ("NetworkAclId", "VpcId", "IsDefault"),
    ),
    "inventory/ec2_route_tables": (
        "ec2",
        "describe_route_tables",
        "RouteTables",
        ("RouteTableId", "VpcId", "Associations"),
    ),
    "inventory/ec2_internet_gateways": (
        "ec2",
        "describe_internet_gateways",
        "InternetGateways",
        ("InternetGatewayId", "Attachments"),
    ),
    "inventory/ec2_nat_gateways": (
        "ec2",
        "describe_nat_gateways",
        "NatGateways",
        ("NatGatewayId",),
    ),
    "inventory/ec2_volumes": ("ec2", "describe_volumes", "Volumes", ("VolumeId",)),
    "inventory/ec2_addresses": (
        "ec2",
        "describe_addresses",
        "Addresses",
        ("AllocationId", "PublicIp"),
    ),
    "inventory/elasticloadbalancingv2_load_balancers": (
        "elbv2",
        "describe_load_balancers",
        "LoadBalancers",
        ("LoadBalancerArn",),
    ),
    "inventory/elasticloadbalancing_load_balancers": (
        "elb",
        "describe_load_balancers",
        "LoadBalancerDescriptions",
        ("LoadBalancerName",),
    ),
    "inventory/rds_instances": (
        "rds",
        "describe_db_instances",
        "DBInstances",
        ("DBInstanceIdentifier",),
    ),
    "inventory/rds_clusters": (
        "rds",
        "describe_db_clusters",
        "DBClusters",
        ("DBClusterIdentifier",),
    ),
    "inventory/lambda_functions": (
        "lambda",
        "list_functions",
        "Functions",
        _FUNCTION_IDENTIFIERS,
    ),
    "inventory/ecs_clusters": ("ecs", "list_clusters", "clusterArns", ()),
    "inventory/eks_clusters": ("eks", "list_clusters", "clusters", ()),
    "inventory/dynamodb_tables": ("dynamodb", "list_tables", "TableNames", ()),
    "inventory/sqs_queues": ("sqs", "list_queues", "QueueUrls", ()),
    "inventory/sns_topics": ("sns", "list_topics", "Topics", ("TopicArn",)),
    "inventory/ecr_repositories": (
        "ecr",
        "describe_repositories",
        "repositories",
        ("repositoryName",),
    ),
    "inventory/secretsmanager_secrets": (
        "secretsmanager",
        "list_secrets",
        "SecretList",
        ("Name", "ARN"),
    ),
    "inventory/cloudformation_stacks": (
        "cloudformation",
        "list_stacks",
        "StackSummaries",
        ("StackName", "StackId", "StackStatus"),
    ),
    "inventory/apigateway_rest_apis": ("apigateway", "get_rest_apis", "items", ("id",)),
    "inventory/apigatewayv2_apis": ("apigatewayv2", "get_apis", "Items", ("ApiId",)),
    "inventory/efs_file_systems": (
        "efs",
        "describe_file_systems",
        "FileSystems",
        ("FileSystemId",),
    ),
}
GLOBAL_TYPES = {
    "inventory/s3_buckets": ("s3", "list_buckets", "Buckets", ("Name",)),
    "inventory/cloudfront_distributions": ("cloudfront", "list_distributions", "Items", ("Id",)),
    "inventory/route53_hosted_zones": ("route53", "list_hosted_zones", "HostedZones", ("Id",)),
}

# Explicit IAM authorization-reference actions, indexed by evidence key.
INVENTORY_ACTIONS = {
    "inventory/regions": ("ec2:DescribeRegions",),
    "inventory/ec2_instances": ("ec2:DescribeInstances",),
    "inventory/ec2_vpcs": ("ec2:DescribeVpcs",),
    "inventory/ec2_subnets": ("ec2:DescribeSubnets",),
    "inventory/ec2_security_groups": ("ec2:DescribeSecurityGroups",),
    "inventory/ec2_network_acls": ("ec2:DescribeNetworkAcls",),
    "inventory/ec2_route_tables": ("ec2:DescribeRouteTables",),
    "inventory/ec2_internet_gateways": ("ec2:DescribeInternetGateways",),
    "inventory/ec2_nat_gateways": ("ec2:DescribeNatGateways",),
    "inventory/ec2_volumes": ("ec2:DescribeVolumes",),
    "inventory/ec2_addresses": ("ec2:DescribeAddresses",),
    "inventory/elasticloadbalancingv2_load_balancers": (
        "elasticloadbalancing:DescribeLoadBalancers",
    ),
    "inventory/elasticloadbalancing_load_balancers": (
        "elasticloadbalancing:DescribeLoadBalancers",
    ),
    "inventory/rds_instances": ("rds:DescribeDBInstances",),
    "inventory/rds_clusters": ("rds:DescribeDBClusters",),
    "inventory/lambda_functions": ("lambda:ListFunctions",),
    "inventory/ecs_clusters": ("ecs:ListClusters",),
    "inventory/eks_clusters": ("eks:ListClusters",),
    "inventory/dynamodb_tables": ("dynamodb:ListTables",),
    "inventory/sqs_queues": ("sqs:ListQueues",),
    "inventory/sns_topics": ("sns:ListTopics",),
    "inventory/ecr_repositories": ("ecr:DescribeRepositories",),
    "inventory/secretsmanager_secrets": ("secretsmanager:ListSecrets",),
    "inventory/cloudformation_stacks": ("cloudformation:ListStacks",),
    "inventory/apigateway_rest_apis": ("apigateway:GET",),
    "inventory/apigatewayv2_apis": ("apigateway:GET",),
    "inventory/efs_file_systems": ("elasticfilesystem:DescribeFileSystems",),
    "inventory/s3_buckets": ("s3:ListAllMyBuckets",),
    "inventory/cloudfront_distributions": ("cloudfront:ListDistributions",),
    "inventory/route53_hosted_zones": ("route53:ListHostedZones",),
}


class InventoryRegionsUnavailableError(RuntimeError):
    """Raised when AWS does not return the enabled-region inventory."""

    def __init__(self, entry: EvidenceEntry) -> None:
        self.entry = entry
        self.status = entry.status
        self.error_code = entry.error_code
        self.error_message = entry.error_message
        detail = (
            f"{entry.error_code}: {entry.error_message}" if entry.error_code else "no error details"
        )
        super().__init__(f"cannot enumerate enabled regions ({entry.status.value}): {detail}")


class EnabledRegionsCollector(Collector):
    service = "ec2"
    scope = "global"
    produces = {"inventory/regions": INVENTORY_ACTIONS["inventory/regions"]}

    def collect(self, ctx: CollectionContext):
        entry = collect_call(
            ctx,
            key="inventory/regions",
            region=GLOBAL_REGION,
            client=ctx.client("ec2", GLOBAL_REGION),
            operation="describe_regions",
            result_key="Regions",
            api_calls=self.produces["inventory/regions"],
            AllRegions=True,
        )
        return [entry]


class RegionalInventoryCollector(Collector):
    service = "inventory"
    scope = "regional"
    produces = {key: INVENTORY_ACTIONS[key] for key in REGIONAL_TYPES}

    def collect(self, ctx: CollectionContext):
        if ctx.raw_recorder is not None:
            ctx = replace(ctx, raw_recorder=_WorkloadArchive(ctx.raw_recorder))
        for region in ctx.regions:
            for key, (service, _, _, _) in REGIONAL_TYPES.items():
                try:
                    client = ctx.client(service, region)
                except Exception as exc:  # noqa: BLE001 - preserve failures per type
                    yield _failure_entry(
                        ctx,
                        key=key,
                        region=region,
                        api_calls=self.produces[key],
                        exc=exc,
                        service_disabled=(),
                    )
                    continue
                yield self._collect_type(ctx, region, key, client)

    def _collect_type(
        self, ctx: CollectionContext, region: str, key: str, client: Any
    ) -> EvidenceEntry:
        service, operation, result_key, fields = REGIONAL_TYPES[key]
        calls = self.produces[key]
        details = dict(ctx=ctx, key=key, region=region, client=client, api_calls=calls)
        # Project workloads before JSON normalization can turn a datetime into a string.
        # Literal operations keep the read-only static API contract auditable.
        if operation == "describe_instances":
            return collect_paginated_multi(
                **details,
                operation="describe_instances",
                result_keys=(result_key,),
                transform=_instance_inventory,
            )
        if operation == "list_functions":
            return collect_paginated_multi(
                **details,
                operation="list_functions",
                result_keys=(result_key,),
                transform=_function_inventory,
            )
        args = dict(details, result_key=result_key)
        if operation == "describe_vpcs":
            entry = collect_paginated(**args, operation="describe_vpcs")
        elif operation == "describe_subnets":
            entry = collect_paginated(**args, operation="describe_subnets")
        elif operation == "describe_security_groups":
            entry = collect_paginated(**args, operation="describe_security_groups")
        elif operation == "describe_network_acls":
            entry = collect_paginated(**args, operation="describe_network_acls")
        elif operation == "describe_route_tables":
            entry = collect_paginated(**args, operation="describe_route_tables")
        elif operation == "describe_internet_gateways":
            entry = collect_paginated(**args, operation="describe_internet_gateways")
        elif operation == "describe_nat_gateways":
            entry = collect_paginated(**args, operation="describe_nat_gateways")
        elif operation == "describe_volumes":
            entry = collect_paginated(**args, operation="describe_volumes")
        elif operation == "describe_addresses":
            entry = collect_call(**args, operation="describe_addresses")
        elif operation == "describe_load_balancers":
            entry = collect_paginated(**args, operation="describe_load_balancers")
        elif operation == "describe_db_instances":
            entry = collect_paginated(**args, operation="describe_db_instances")
        elif operation == "describe_db_clusters":
            entry = collect_paginated(**args, operation="describe_db_clusters")
        elif operation == "list_clusters":
            entry = collect_paginated(**args, operation="list_clusters")
        elif operation == "list_tables":
            entry = collect_paginated(**args, operation="list_tables")
        elif operation == "list_queues":
            entry = collect_paginated(**args, operation="list_queues")
        elif operation == "list_topics":
            entry = collect_paginated(**args, operation="list_topics")
        elif operation == "describe_repositories":
            entry = collect_paginated(**args, operation="describe_repositories")
        elif operation == "list_secrets":
            entry = collect_paginated(**args, operation="list_secrets")
        elif operation == "list_stacks":
            entry = collect_paginated(**args, operation="list_stacks")
        elif operation == "get_rest_apis":
            entry = collect_paginated(**args, operation="get_rest_apis")
        elif operation == "get_apis":
            entry = collect_paginated(**args, operation="get_apis")
        elif operation == "describe_file_systems":
            entry = collect_paginated(**args, operation="describe_file_systems")
        else:
            raise ValueError(f"unsupported regional inventory operation: {operation}")
        return _summarize(ctx, entry, fields)


class GlobalInventoryCollector(Collector):
    service = "inventory_global"
    scope = "global"
    produces = {key: INVENTORY_ACTIONS[key] for key in GLOBAL_TYPES}

    def collect(self, ctx: CollectionContext):
        for key, (service, _, result_key, fields) in GLOBAL_TYPES.items():
            try:
                client = ctx.client(service, GLOBAL_REGION)
            except Exception as exc:  # noqa: BLE001 - preserve failures per key
                yield _failure_entry(
                    ctx,
                    key=key,
                    region=GLOBAL_REGION,
                    api_calls=self.produces[key],
                    exc=exc,
                    service_disabled=(),
                )
                continue
            args = dict(
                ctx=ctx,
                key=key,
                region=GLOBAL_REGION,
                client=client,
                result_key=result_key,
                api_calls=self.produces[key],
            )
            if service == "s3":
                entry = collect_paginated(**args, operation="list_buckets")
            elif service == "cloudfront":
                # CloudFront's Items live under DistributionList in each page.
                items: list[Any] = []
                try:
                    for page in client.get_paginator("list_distributions").paginate():
                        items.extend(page["DistributionList"].get("Items", ()))
                except Exception as exc:  # noqa: BLE001 - discard partial pages
                    entry = _failure_entry(
                        ctx,
                        key=key,
                        region=GLOBAL_REGION,
                        api_calls=self.produces[key],
                        exc=exc,
                        service_disabled=(),
                    )
                else:
                    entry = _build_entry(
                        ctx,
                        key=key,
                        region=GLOBAL_REGION,
                        status=CollectionStatus.collected,
                        data=items,
                        api_calls=self.produces[key],
                    )
            else:
                entry = collect_paginated(**args, operation="list_hosted_zones")
            yield _summarize(ctx, entry, fields)


def _instance_reference(item: Any) -> dict:
    if not isinstance(item, Mapping) or not isinstance(item.get("InstanceId"), str):
        return {}
    # The API omits the profile when there is none. Only that omission becomes null;
    # legacy rows lack the normalized key, and malformed values never become null.
    profile = item.get("IamInstanceProfile")
    reference = {
        key: profile[key]
        for key in ("Arn", "Id")
        if isinstance(profile, Mapping) and isinstance(profile.get(key), str)
    }
    row = {
        "InstanceId": item["InstanceId"],
        "IamInstanceProfile": reference if "IamInstanceProfile" in item else None,
        **_nonempty_strings(item, "ImageId", "PlatformDetails"),
    }
    if "KeyName" in item:
        if key_name(name := item["KeyName"]):
            row["KeyName"] = name
        else:
            # Keep malformed values omitted, without construing them as API omission.
            row["KeyNameMalformed"] = True
    state = _nonempty_strings(item.get("State"), "Name")
    if state:
        row["State"] = state
    launch_time = item.get("LaunchTime")
    if isinstance(launch_time, datetime):
        row["LaunchTime"] = launch_time
    metadata = item.get("MetadataOptions")
    if isinstance(metadata, Mapping):
        options = _nonempty_strings(metadata, "HttpTokens", "HttpEndpoint")
        hop_limit = metadata.get("HttpPutResponseHopLimit")
        if type(hop_limit) is int:
            options["HttpPutResponseHopLimit"] = hop_limit
        if options:
            row["MetadataOptions"] = options
    return row


def _nonempty_strings(item: Any, *fields: str) -> dict:
    if not isinstance(item, Mapping):
        return {}
    return {
        field: item[field] for field in fields if isinstance(item.get(field), str) and item[field]
    }


def _function_reference(item: Any) -> dict:
    if not isinstance(item, Mapping):
        return {}  # Keep malformed rows countable, as in the original inventory.
    row = {
        field: item[field] for field in _FUNCTION_IDENTIFIERS if isinstance(item.get(field), str)
    }
    row.update(_nonempty_strings(item, "Runtime", "PackageType", "LastModified"))
    architectures = item.get("Architectures")
    if (
        isinstance(architectures, list)
        and architectures
        and all(isinstance(value, str) and value for value in architectures)
    ):
        row["Architectures"] = architectures
    layers = item.get("Layers")
    if isinstance(layers, list):
        arns = [reference for layer in layers if (reference := _nonempty_strings(layer, "Arn"))]
        if arns:
            row["Layers"] = arns
    return row


def _reservation_instances(reservation: Any) -> list | tuple | None:
    instances = reservation.get("Instances") if isinstance(reservation, Mapping) else None
    return instances if isinstance(instances, (list, tuple)) else None


def _instance_inventory(payload: dict) -> dict:
    resources = []
    for reservation in payload["Reservations"]:
        instances = _reservation_instances(reservation)
        if instances is None:
            raise ValueError("DescribeInstances returned a malformed reservation")
        resources.extend(_instance_reference(instance) for instance in instances)
    return {"count": len(resources), "resources": resources}


def _function_inventory(payload: dict) -> dict:
    resources = [_function_reference(item) for item in payload["Functions"]]
    return {"count": len(resources), "resources": resources}


@dataclass(frozen=True)
class _WorkloadArchive:
    """Project these inventory pages before the shared recorder can persist them."""

    recorder: Any

    def capture(self, **record: Any) -> None:
        operation = (record["service"], record["operation"])
        response = record["response"]
        if operation == ("ec2", "DescribeInstances"):
            record["response_metadata"] = {}
            if isinstance(response, Mapping):
                page = _nonempty_strings(response, "NextToken")
                reservations = response.get("Reservations")
                if isinstance(reservations, list):
                    page["Reservations"] = [
                        {"Instances": [_instance_reference(item) for item in instances]}
                        if (instances := _reservation_instances(reservation)) is not None
                        else {}
                        for reservation in reservations
                    ]
                record["response"] = page
        elif operation == ("lambda", "ListFunctions"):
            record["response_metadata"] = {}
            if isinstance(response, Mapping):
                page = _nonempty_strings(response, "NextMarker")
                functions = response.get("Functions")
                if isinstance(functions, list):
                    page["Functions"] = [_function_reference(item) for item in functions]
                record["response"] = page
        self.recorder.capture(**record)


def _summarize(
    ctx: CollectionContext, entry: EvidenceEntry, fields: tuple[str, ...]
) -> EvidenceEntry:
    if entry.status is not CollectionStatus.collected:
        return entry
    resources = _project_resources(entry.key, entry.data, fields)
    return _build_entry(
        ctx,
        key=entry.key,
        region=entry.region,
        status=CollectionStatus.collected,
        data={"count": len(resources), "resources": resources},
        api_calls=entry.api_calls,
    )


def _project_resources(key: str, items: Any, fields: tuple[str, ...]) -> list[dict]:
    if key == "inventory/cloudformation_stacks":
        items = [item for item in items if item.get("StackStatus") != "DELETE_COMPLETE"]
    scalar_fields = {
        "inventory/ecs_clusters": "ClusterArn",
        "inventory/eks_clusters": "ClusterName",
        "inventory/dynamodb_tables": "TableName",
        "inventory/sqs_queues": "QueueUrl",
    }
    return [
        {field: item[field] for field in fields if field in item}
        if isinstance(item, Mapping)
        else {scalar_fields[key]: item}
        for item in items
    ]


def inventory_collectors() -> tuple[Collector, ...]:
    """Fresh collectors for inventory; not the full snapshot collector list."""
    return (EnabledRegionsCollector(), RegionalInventoryCollector(), GlobalInventoryCollector())


def collect_inventory(
    ctx: CollectionContext,
    *,
    progress: ProgressCallback | None = None,
) -> tuple[tuple[EvidenceEntry, ...], InventoryProposal]:
    """Collect all enabled regions and return (entries, proposed region scope)."""
    runner_options = {} if progress is None else {"progress": progress}
    enabled = run_collectors(ctx, [EnabledRegionsCollector()], **runner_options).entries[0]
    if enabled.status is not CollectionStatus.collected:
        raise InventoryRegionsUnavailableError(enabled)
    regions = tuple(
        sorted(
            item["RegionName"]
            for item in enabled.data
            if item.get("OptInStatus") in ("opted-in", "opt-in-not-required")
        )
    )
    snapshot = run_collectors(
        replace(ctx, regions=regions),
        [RegionalInventoryCollector(), GlobalInventoryCollector()],
        **runner_options,
    )
    regional = tuple(entry for entry in snapshot.entries if entry.region != GLOBAL_REGION)
    global_entries = tuple(entry for entry in snapshot.entries if entry.region == GLOBAL_REGION)
    return (enabled, *snapshot.entries), propose_inventory(enabled, regional, global_entries)
