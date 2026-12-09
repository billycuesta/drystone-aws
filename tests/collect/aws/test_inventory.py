"""Hermetic inventory collector and orchestration contract tests."""

from collections.abc import Mapping

import pytest
from botocore.exceptions import ClientError

from drystone.collect.aws import default_collectors, inventory_collectors
from drystone.collect.aws.inventory import (
    GLOBAL_TYPES,
    REGIONAL_TYPES,
    EnabledRegionsCollector,
    GlobalInventoryCollector,
    RegionalInventoryCollector,
    collect_inventory,
)
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME


def contains_response_metadata(value):
    if isinstance(value, Mapping):
        return "ResponseMetadata" in value or any(
            contains_response_metadata(child) for child in value.values()
        )
    if isinstance(value, (list, tuple)):
        return any(contains_response_metadata(child) for child in value)
    return False


class Pages:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        yield from self.pages


class Client:
    def __init__(self, responses=None, errors=None):
        self.responses = responses or {}
        self.errors = errors or {}
        self.calls = []
        self.paginator_calls = []
        self.direct_calls = []

    def get_paginator(self, operation):
        self.calls.append(operation)
        self.paginator_calls.append(operation)
        if operation in self.errors:
            raise self.errors[operation]
        return Pages(self.responses.get(operation, []))

    def __getattr__(self, operation):
        def call(**kwargs):
            self.calls.append(operation)
            self.direct_calls.append(operation)
            if operation in self.errors:
                raise self.errors[operation]
            return self.responses[operation][0]

        return call


class Session:
    def __init__(self, clients):
        self.clients = clients
        self.calls = []

    def client(self, service_name, region_name, config):
        self.calls.append((service_name, region_name))
        return self.clients[(service_name, region_name)]


def context(clients, regions=("eu-west-1",)):
    session = Session(clients)
    ctx = CollectionContext(
        session=session, account_id="123456789012", regions=regions, clock=lambda: FIXED_TIME
    )
    return ctx, session


def test_enabled_regions_preserves_opt_in_status():
    client = Client(
        {
            "describe_regions": [
                {
                    "Regions": [
                        {"RegionName": "eu-west-1", "OptInStatus": "opt-in-not-required"},
                        {"RegionName": "af-south-1", "OptInStatus": "not-opted-in"},
                    ]
                }
            ]
        }
    )
    ctx, _ = context({("ec2", "us-east-1"): client})
    entry = list(EnabledRegionsCollector().collect(ctx))[0]
    assert entry.key == "inventory/regions"
    assert entry.data[1]["OptInStatus"] == "not-opted-in"
    assert client.calls == ["describe_regions"]


@pytest.mark.parametrize(
    "key,operation,result_key,item",
    [
        (
            "inventory/ec2_instances",
            "describe_instances",
            "Reservations",
            {"Instances": [{"InstanceId": "i-1"}]},
        ),
        ("inventory/ec2_vpcs", "describe_vpcs", "Vpcs", {"VpcId": "vpc-1", "IsDefault": True}),
        (
            "inventory/ec2_subnets",
            "describe_subnets",
            "Subnets",
            {"SubnetId": "s-1", "VpcId": "vpc-1", "DefaultForAz": True},
        ),
        (
            "inventory/ec2_security_groups",
            "describe_security_groups",
            "SecurityGroups",
            {"GroupId": "sg-1", "GroupName": "default", "VpcId": "vpc-1"},
        ),
        (
            "inventory/ec2_network_acls",
            "describe_network_acls",
            "NetworkAcls",
            {"NetworkAclId": "acl-1", "IsDefault": True, "VpcId": "vpc-1"},
        ),
        (
            "inventory/ec2_route_tables",
            "describe_route_tables",
            "RouteTables",
            {"RouteTableId": "rtb-1", "VpcId": "vpc-1", "Associations": [{"Main": True}]},
        ),
        (
            "inventory/ec2_internet_gateways",
            "describe_internet_gateways",
            "InternetGateways",
            {"InternetGatewayId": "igw-1", "Attachments": [{"VpcId": "vpc-1"}]},
        ),
        (
            "inventory/ec2_nat_gateways",
            "describe_nat_gateways",
            "NatGateways",
            {"NatGatewayId": "nat-1"},
        ),
        ("inventory/ec2_volumes", "describe_volumes", "Volumes", {"VolumeId": "vol-1"}),
        (
            "inventory/elasticloadbalancingv2_load_balancers",
            "describe_load_balancers",
            "LoadBalancers",
            {"LoadBalancerArn": "lb-1"},
        ),
        (
            "inventory/elasticloadbalancing_load_balancers",
            "describe_load_balancers",
            "LoadBalancerDescriptions",
            {"LoadBalancerName": "lb-1"},
        ),
        (
            "inventory/rds_instances",
            "describe_db_instances",
            "DBInstances",
            {"DBInstanceIdentifier": "db-1"},
        ),
        (
            "inventory/rds_clusters",
            "describe_db_clusters",
            "DBClusters",
            {"DBClusterIdentifier": "db-1"},
        ),
        ("inventory/lambda_functions", "list_functions", "Functions", {"FunctionName": "fn"}),
        ("inventory/ecs_clusters", "list_clusters", "clusterArns", "arn:cluster"),
        ("inventory/eks_clusters", "list_clusters", "clusters", "cluster"),
        ("inventory/dynamodb_tables", "list_tables", "TableNames", "table"),
        ("inventory/sqs_queues", "list_queues", "QueueUrls", "https://sqs.example/queue"),
        ("inventory/sns_topics", "list_topics", "Topics", {"TopicArn": "arn:topic"}),
        (
            "inventory/ecr_repositories",
            "describe_repositories",
            "repositories",
            {"repositoryName": "repo"},
        ),
        ("inventory/secretsmanager_secrets", "list_secrets", "SecretList", {"Name": "secret"}),
        (
            "inventory/cloudformation_stacks",
            "list_stacks",
            "StackSummaries",
            {"StackName": "stack"},
        ),
        ("inventory/apigateway_rest_apis", "get_rest_apis", "items", {"id": "api"}),
        ("inventory/apigatewayv2_apis", "get_apis", "Items", {"ApiId": "api"}),
        (
            "inventory/efs_file_systems",
            "describe_file_systems",
            "FileSystems",
            {"FileSystemId": "fs-1"},
        ),
    ],
)
def test_each_regional_resource_type_counts_all_pages(key, operation, result_key, item):
    client = Client({operation: [{result_key: [item]}, {result_key: [item]}]})
    ctx, _ = context({})
    entry = RegionalInventoryCollector()._collect_type(ctx, "eu-west-1", key, client)
    assert entry.status is CollectionStatus.collected
    assert entry.data["count"] == 2
    assert len(entry.data["resources"]) == 2


def test_lambda_inventory_retains_only_assignment_fields_across_pages():
    function = {
        "FunctionName": "report",
        "FunctionArn": "arn:aws:lambda:eu-west-1:123456789012:function:report",
        "Role": "arn:aws:iam::123456789012:role/jobs/report",
    }
    client = Client(
        {
            "list_functions": [
                {"Functions": [{**function, "Environment": {"Variables": {}}, "CodeSize": 42}]},
                {"Functions": [{"FunctionName": "legacy-shape", "Runtime": "python3.12"}]},
            ]
        }
    )
    ctx, session = context({("lambda", "eu-west-1"): client})
    entries = {entry.key: entry for entry in RegionalInventoryCollector().collect(ctx)}
    saved = entries["inventory/lambda_functions"]
    assert saved.status is CollectionStatus.collected
    assert saved.model_dump()["data"] == {
        "count": 2,
        "resources": [function, {"FunctionName": "legacy-shape", "Runtime": "python3.12"}],
    }
    assert saved.api_calls == ("lambda:ListFunctions",)
    assert session.calls.count(("lambda", "eu-west-1")) == 1
    assert client.calls == client.paginator_calls == ["list_functions"]
    assert not client.direct_calls


def test_ec2_inventory_retains_only_profile_reference_and_distinguishes_absence():
    profile = {
        "Arn": "arn:aws:iam::123456789012:instance-profile/compute/service-profile",
        "Id": "AIPAXXXXXXXXXXXXXXXXX",
    }
    client = Client(
        {
            "describe_instances": [
                {
                    "Reservations": [
                        {
                            "Instances": [
                                {
                                    "InstanceId": "i-0123456789abcdef0",
                                    "IamInstanceProfile": {
                                        **profile,
                                        "Tags": [{"Key": "private", "Value": "unused"}],
                                    },
                                    "ImageId": "ami-123",
                                },
                                {"InstanceId": "i-0123456789abcdef1"},
                            ]
                        }
                    ]
                },
                {
                    "Reservations": [
                        {
                            "Instances": [
                                {"InstanceId": "i-0123456789abcdef2", "IamInstanceProfile": None},
                                {
                                    "InstanceId": "i-0123456789abcdef3",
                                    "IamInstanceProfile": {"Arn": []},
                                },
                                "malformed-row",
                            ]
                        }
                    ]
                },
            ],
        }
    )
    ctx, _ = context({})
    saved = RegionalInventoryCollector()._collect_type(
        ctx, "eu-west-1", "inventory/ec2_instances", client
    )
    assert saved.status is CollectionStatus.collected
    assert saved.model_dump()["data"] == {
        "count": 5,
        "resources": [
            {
                "InstanceId": "i-0123456789abcdef0",
                "IamInstanceProfile": profile,
                "ImageId": "ami-123",
            },
            {"InstanceId": "i-0123456789abcdef1", "IamInstanceProfile": None},
            {"InstanceId": "i-0123456789abcdef2", "IamInstanceProfile": {}},
            {"InstanceId": "i-0123456789abcdef3", "IamInstanceProfile": {}},
            {},
        ],
    }
    assert saved.api_calls == ("ec2:DescribeInstances",)
    assert client.calls == client.paginator_calls == ["describe_instances"]
    assert not client.direct_calls


def test_ec2_inventory_does_not_treat_a_malformed_reservation_as_empty():
    client = Client({"describe_instances": [{"Reservations": [{"Instances": None}]}]})
    ctx, _ = context({})
    saved = RegionalInventoryCollector()._collect_type(
        ctx, "eu-west-1", "inventory/ec2_instances", client
    )
    assert saved.status is CollectionStatus.error
    assert saved.data is None
    assert client.calls == client.paginator_calls == ["describe_instances"]


def test_ec2_inventory_keeps_denied_collection_distinct_from_empty():
    client = Client(
        errors={
            "describe_instances": ClientError(
                {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
                "DescribeInstances",
            )
        }
    )
    ctx, _ = context({})
    saved = RegionalInventoryCollector()._collect_type(
        ctx, "eu-west-1", "inventory/ec2_instances", client
    )
    assert saved.status is CollectionStatus.access_denied
    assert saved.data is None
    assert client.calls == client.paginator_calls == ["describe_instances"]


def test_inventory_collectors_do_not_store_response_metadata():
    metadata = {"RequestId": "request-id", "RetryAttempts": 0}
    clients = {}
    for service, operation, result_key, _ in REGIONAL_TYPES.values():
        client = clients.setdefault((service, "eu-west-1"), Client())
        client.responses[operation] = [{result_key: [], "ResponseMetadata": metadata}]
    for service, operation, result_key, _ in GLOBAL_TYPES.values():
        client = clients.setdefault((service, "us-east-1"), Client())
        if service == "cloudfront":
            response = {"DistributionList": {"Items": []}, "ResponseMetadata": metadata}
        else:
            response = {result_key: [], "ResponseMetadata": metadata}
        client.responses[operation] = [response]
    clients.setdefault(("ec2", "us-east-1"), Client()).responses["describe_regions"] = [
        {
            "Regions": [{"RegionName": "eu-west-1", "OptInStatus": "opt-in-not-required"}],
            "ResponseMetadata": metadata,
        }
    ]
    ctx, _ = context(clients)
    entries = [entry for collector in inventory_collectors() for entry in collector.collect(ctx)]

    assert all(entry.status is CollectionStatus.collected for entry in entries)
    assert not any(contains_response_metadata(entry.data) for entry in entries)


def test_deleted_cloudformation_stack_is_not_counted_as_a_resource():
    client = Client(
        {
            "list_stacks": [
                {"StackSummaries": [{"StackName": "old", "StackStatus": "DELETE_COMPLETE"}]}
            ]
        }
    )
    ctx, _ = context({})
    entry = RegionalInventoryCollector()._collect_type(
        ctx, "eu-west-1", "inventory/cloudformation_stacks", client
    )
    assert entry.data["count"] == 0


def test_elastic_ip_inventory_uses_one_non_paginated_api_call():
    client = Client(
        {
            "describe_addresses": [
                {
                    "Addresses": [
                        {"AllocationId": "eipalloc-1"},
                        {"AllocationId": "eipalloc-2"},
                    ]
                }
            ]
        }
    )
    ctx, _ = context({})
    entry = RegionalInventoryCollector()._collect_type(
        ctx, "eu-west-1", "inventory/ec2_addresses", client
    )
    assert entry.data["count"] == 2
    assert [resource["AllocationId"] for resource in entry.data["resources"]] == [
        "eipalloc-1",
        "eipalloc-2",
    ]
    assert client.paginator_calls == []
    assert client.direct_calls == ["describe_addresses"]


def test_denied_type_does_not_hide_other_types():
    denied = Client(
        errors={
            "describe_vpcs": ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "denied"}}, "DescribeVpcs"
            )
        }
    )
    ctx, _ = context({})
    collector = RegionalInventoryCollector()
    bad = collector._collect_type(ctx, "eu-west-1", "inventory/ec2_vpcs", denied)
    good = collector._collect_type(
        ctx,
        "eu-west-1",
        "inventory/ec2_instances",
        Client({"describe_instances": [{"Reservations": []}]}),
    )
    assert bad.status is CollectionStatus.access_denied
    assert bad.data is None
    assert good.status is CollectionStatus.collected
    assert good.data["count"] == 0


def test_global_counts_are_paginated_and_independent():
    clients = {
        (service, "us-east-1"): Client({operation: [{result: [item]}, {result: [item]}]})
        for service, operation, result, item in [
            ("s3", "list_buckets", "Buckets", {"Name": "bucket"}),
            ("cloudfront", "list_distributions", "DistributionList", {"Items": [{"Id": "dist"}]}),
            ("route53", "list_hosted_zones", "HostedZones", {"Id": "zone"}),
        ]
    }
    clients[("cloudfront", "us-east-1")] = Client(
        {
            "list_distributions": [
                {"DistributionList": {"Items": [{"Id": "dist-1"}]}},
                {"DistributionList": {"Items": [{"Id": "dist-2"}]}},
            ]
        }
    )
    ctx, _ = context(clients)
    entries = list(GlobalInventoryCollector().collect(ctx))
    assert {entry.key: entry.data["count"] for entry in entries} == {
        "inventory/s3_buckets": 2,
        "inventory/cloudfront_distributions": 2,
        "inventory/route53_hosted_zones": 2,
    }


def test_collect_inventory_proposes_active_region_from_real_collector_entries():
    from drystone.collect.aws.inventory import GLOBAL_TYPES, REGIONAL_TYPES

    clients = {}
    for service, _, _, _ in (*REGIONAL_TYPES.values(), *GLOBAL_TYPES.values()):
        region = "us-east-1" if service in {"s3", "cloudfront", "route53"} else "eu-west-1"
        clients[(service, region)] = Client()
    clients[("ec2", "us-east-1")] = Client(
        {
            "describe_regions": [
                {
                    "Regions": [
                        {"RegionName": "eu-west-1", "OptInStatus": "opted-in"},
                        {"RegionName": "af-south-1", "OptInStatus": "not-opted-in"},
                    ]
                }
            ]
        }
    )
    clients[("ec2", "eu-west-1")].responses["describe_instances"] = [
        {"Reservations": [{"Instances": [{"InstanceId": "i-1"}]}]}
    ]
    clients[("ec2", "eu-west-1")].responses["describe_addresses"] = [{"Addresses": []}]
    clients[("cloudfront", "us-east-1")].responses["list_distributions"] = [
        {"DistributionList": {"Items": []}}
    ]
    ctx, session = context(clients)
    entries, proposal = collect_inventory(ctx)
    assert proposal.active_regions == ("eu-west-1",)
    assert proposal.not_enabled_regions == ("af-south-1",)
    assert proposal.regional_counts["eu-west-1"]["inventory/ec2_instances"] == 1
    assert len(entries) == 1 + len(REGIONAL_TYPES) + len(GLOBAL_TYPES)
    assert all(region != "af-south-1" for _, region in session.calls)


def test_collect_inventory_scans_enabled_regions_only(monkeypatch):
    from drystone.collect.aws import inventory

    seen = []
    # Inject fake runner results without making live API calls.
    enabled = Client(
        {
            "describe_regions": [
                {
                    "Regions": [
                        {"RegionName": "eu-west-1", "OptInStatus": "opted-in"},
                        {"RegionName": "af-south-1", "OptInStatus": "not-opted-in"},
                    ]
                }
            ]
        }
    )
    ctx, _ = context({("ec2", "us-east-1"): enabled})
    monkeypatch.setattr(
        inventory,
        "run_collectors",
        lambda ctx, collectors: (
            seen.append(ctx.regions)
            or type(
                "Result",
                (),
                {"entries": tuple(collectors[0].collect(ctx)) if len(collectors) == 1 else ()},
            )()
        ),
    )
    entries, proposal = collect_inventory(ctx)
    assert seen == [("eu-west-1",), ("eu-west-1",)]
    assert proposal.enabled_regions == ("eu-west-1",)
    assert proposal.not_enabled_regions == ("af-south-1",)
    assert entries[0].key == "inventory/regions"


def test_inventory_keys_are_namespaced_and_do_not_overlap_snapshot_collectors():
    inventory_keys = {key for collector in inventory_collectors() for key in collector.produces}
    snapshot_keys = {key for collector in default_collectors() for key in collector.produces}
    assert inventory_keys
    assert all(key.startswith("inventory/") for key in inventory_keys)
    assert inventory_keys.isdisjoint(snapshot_keys)


def test_every_inventory_key_declares_its_exact_iam_action():
    expected = {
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
    actual = {
        key: actions
        for collector in inventory_collectors()
        for key, actions in collector.produces.items()
    }
    assert actual == expected


def test_region_enumeration_failure_uses_importable_error_with_reason(monkeypatch):
    from drystone.collect.aws import inventory

    error_type = getattr(inventory, "InventoryRegionsUnavailableError", None)
    assert isinstance(error_type, type)
    denied = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "region listing denied"}},
        "DescribeRegions",
    )
    failed_entry = list(
        EnabledRegionsCollector().collect(
            context({("ec2", "us-east-1"): Client(errors={"describe_regions": denied})})[0]
        )
    )[0]
    monkeypatch.setattr(
        inventory,
        "run_collectors",
        lambda ctx, collectors: type("Result", (), {"entries": (failed_entry,)})(),
    )
    with pytest.raises(error_type, match="AccessDenied.*region listing denied"):
        collect_inventory(context({})[0])


@pytest.fixture
def workload_inventory_snapshot(tmp_path, session):
    import json
    from urllib.parse import parse_qs

    from botocore.awsrequest import AWSResponse

    from drystone.project.snapshots import take_snapshot
    from tests.collect.aws.test_s3_destinations import Body

    region = "eu-west-1"
    ec2 = session.client("ec2", region_name=region)
    global_ec2 = session.client("ec2", region_name="us-east-1")
    function_client = session.client("lambda", region_name=region)
    instance = """
      <item>
        <instanceId>i-full</instanceId>
        <iamInstanceProfile><arn>arn:aws:iam::123456789012:instance-profile/app</arn>
          <id>AIPAXXXXXXXXXXXXXXXXX</id></iamInstanceProfile>
        <imageId>ami-example</imageId>
        <instanceState><name>stopped</name><code>80</code></instanceState>
        <launchTime>2026-10-08T11:00:00+01:00</launchTime>
        <platformDetails>Linux/UNIX</platformDetails>
        <metadataOptions><httpTokens>required</httpTokens>
          <httpPutResponseHopLimit>2</httpPutResponseHopLimit><httpEndpoint>enabled</httpEndpoint>
          <state>applied</state><httpProtocolIpv6>disabled</httpProtocolIpv6></metadataOptions>
        <subnetId>subnet-private</subnetId>
        <tagSet><item><key>Exclude</key><value>DO_NOT_PERSIST</value></item></tagSet>
      </item>
    """
    function = {
        "FunctionName": "fn-full",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:fn-full",
        "Role": "arn:aws:iam::123456789012:role/app",
        "Runtime": "python3.12",
        "PackageType": "Zip",
        "Architectures": ["arm64"],
        "Layers": [
            {"Arn": "arn:aws:lambda:us-east-1:123456789012:layer:first:1", "CodeSize": 12},
            {"CodeSize": 21},
            {"Arn": "arn:aws:lambda:us-east-1:123456789012:layer:second:2", "CodeSize": 22},
        ],
        "LastModified": "2025-01-02T03:04:05.000+0000",
        "Environment": {"Variables": {"Exclude": "DO_NOT_PERSIST"}},
        "VpcConfig": {"VpcId": "vpc-private"},
        "CodeSize": 42,
    }
    requests = {"DescribeInstances": [], "ListFunctions": []}

    def reply(request, event_name, **_):
        op = event_name.rsplit(".", 1)[-1]
        if op == "DescribeRegions":
            body = (
                "<DescribeRegionsResponse><regionInfo><item>"
                "<regionName>eu-west-1</regionName><optInStatus>opt-in-not-required</optInStatus>"
                "</item></regionInfo></DescribeRegionsResponse>"
            )
        elif op == "DescribeInstances":
            marker = parse_qs(request.body).get("NextToken", [])
            requests[op].append(marker)
            if marker == []:
                rows = instance
                next_token = "<nextToken>instance-next</nextToken>"
            else:
                rows = (
                    "<item><instanceId>i-absent</instanceId></item>"
                    "<item><instanceId>i-malformed</instanceId></item>"
                )
                next_token = ""
            body = (
                f"<DescribeInstancesResponse><reservationSet><item><instancesSet>{rows}"
                f"</instancesSet></item></reservationSet>{next_token}</DescribeInstancesResponse>"
            )
        elif op == "ListFunctions":
            marker = parse_qs(request.url.partition("?")[2]).get("Marker", [])
            requests[op].append(marker)
            body = json.dumps(
                {"Functions": [function], "NextMarker": "function-next"}
                if marker == []
                else {
                    "Functions": [
                        {"FunctionName": f"fn-{row}"}
                        for row in ("absent", "malformed", "malformed-members")
                    ]
                }
            )
        else:
            body = f"<{op}Response/>"
        return AWSResponse(request.url, 200, {}, Body(body.encode()))

    # EC2's XML parser enforces wire types. Inject invalid types at the parsed response
    # seam, where the collector can actually see them, while still exercising pagination.
    def inject_ec2(parsed, **_):
        if "NextToken" in parsed:
            return
        parsed["Reservations"][0]["Instances"][1].update(
            ImageId=123,
            State={"Name": 80, "Code": 80},
            LaunchTime="2026-10-08T10:00:00Z",  # Parsed EC2 timestamps must be datetimes.
            PlatformDetails=[],
            MetadataOptions={
                "HttpTokens": False,
                "HttpPutResponseHopLimit": True,
                "HttpEndpoint": ["enabled"],
                "State": "applied",
            },
        )

    def inject_lambda(parsed, **_):
        if "NextMarker" in parsed:
            return
        parsed["Functions"][1].update(
            Runtime=12, PackageType={}, Architectures="arm64", Layers="layer", LastModified=25
        )
        parsed["Functions"][2].update(Architectures=["arm64", 12], Layers=[{}, {"Arn": 21}])

    for client in (global_ec2, ec2, function_client):
        client.meta.events.register("before-send", reply)
    ec2.meta.events.register_first("after-call.ec2.DescribeInstances", inject_ec2)
    function_client.meta.events.register_first("after-call.lambda.ListFunctions", inject_lambda)
    ctx, _ = context(
        {
            ("ec2", "us-east-1"): global_ec2,
            ("ec2", region): ec2,
            ("lambda", region): function_client,
        },
        (region,),
    )
    result = take_snapshot(tmp_path, ctx, kind="inventory")
    assert requests == {
        "DescribeInstances": [[], ["instance-next"]],
        "ListFunctions": [[], ["function-next"]],
    }
    return tmp_path / "snapshots" / result.name


def test_inventory_snapshot_retains_only_listed_instance_fields(workload_inventory_snapshot):
    from tests.collect.aws.test_data_access_metadata import _saved

    assert _saved(workload_inventory_snapshot, "inventory/ec2_instances", "eu-west-1")["data"] == {
        "count": 3,
        "resources": [
            {
                "InstanceId": "i-full",
                "IamInstanceProfile": {
                    "Arn": "arn:aws:iam::123456789012:instance-profile/app",
                    "Id": "AIPAXXXXXXXXXXXXXXXXX",
                },
                "ImageId": "ami-example",
                "State": {"Name": "stopped"},
                "LaunchTime": "2026-10-08T10:00:00Z",
                "PlatformDetails": "Linux/UNIX",
                "MetadataOptions": {
                    "HttpTokens": "required",
                    "HttpPutResponseHopLimit": 2,
                    "HttpEndpoint": "enabled",
                },
            },
            {"InstanceId": "i-absent", "IamInstanceProfile": None},
            {"InstanceId": "i-malformed", "IamInstanceProfile": None},
        ],
    }


def test_inventory_snapshot_retains_only_listed_function_fields(workload_inventory_snapshot):
    from tests.collect.aws.test_data_access_metadata import _saved

    saved = _saved(workload_inventory_snapshot, "inventory/lambda_functions", "eu-west-1")
    assert saved["data"] == {
        "count": 4,
        "resources": [
            {
                "FunctionName": "fn-full",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:fn-full",
                "Role": "arn:aws:iam::123456789012:role/app",
                "Runtime": "python3.12",
                "PackageType": "Zip",
                "Architectures": ["arm64"],
                "Layers": [
                    {"Arn": "arn:aws:lambda:us-east-1:123456789012:layer:first:1"},
                    {"Arn": "arn:aws:lambda:us-east-1:123456789012:layer:second:2"},
                ],
                "LastModified": "2025-01-02T03:04:05.000+0000",
            },
            {"FunctionName": "fn-absent"},
            {"FunctionName": "fn-malformed"},
            {"FunctionName": "fn-malformed-members"},
        ],
    }


def test_inventory_workload_raw_archives_exclude_unlisted_response_fields(
    workload_inventory_snapshot,
):
    import json

    from tests.collect.aws.test_data_access_metadata import _archive

    ec2 = _archive(workload_inventory_snapshot, "ec2", "DescribeInstances", "eu-west-1")
    functions = _archive(workload_inventory_snapshot, "lambda", "ListFunctions", "eu-west-1")
    assert len(ec2) == len(functions) == 2
    archive = json.dumps([page["response"] for page in (*ec2, *functions)])
    assert "DO_NOT_PERSIST" not in archive
    assert "subnet-private" not in archive
    assert "vpc-private" not in archive
