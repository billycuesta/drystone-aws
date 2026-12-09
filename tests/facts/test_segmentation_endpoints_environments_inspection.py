import json

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.facts.segmentation import ITEM_FACTS, segmentation_fact
from tests.facts.test_tables import entry

EAST, WEST = "us-east-1", "us-west-2"
VPCS, ENIS, ENDPOINTS = "ec2/vpcs", "ec2/network_interfaces", "ec2/vpc_endpoints"
PEERS, ATTACHMENTS = "ec2/vpc_peering_connections", "ec2/transit_gateway_vpc_attachments"
NFW, DNS = "network-firewall/firewalls", "route53resolver/firewall_rule_group_associations"


def fact(item, sources, **filters):
    view = {
        (key, region): (entry(key, region, data), "test") for (key, region), data in sources.items()
    }
    return segmentation_fact(ITEM_FACTS[item], view, regions=(EAST, WEST), **filters)


@pytest.mark.parametrize(
    ("policy_fields", "full_access"),
    [
        ({}, True),
        (
            {
                "PolicyDocument": json.dumps(
                    {"Statement": {"Effect": "Allow", "Principal": "*", "Action": "*"}}
                )
            },
            True,
        ),
        (
            {
                "PolicyDocument": {
                    "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": ["*"]}]
                }
            },
            True,
        ),
        (
            {
                "PolicyDocument": {
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "*",
                        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-test"}},
                    }
                }
            },
            False,
        ),
        (
            {
                "PolicyDocument": {
                    "Statement": [
                        {"Effect": "Deny", "Principal": "*", "Action": "*"},
                        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"},
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "*",
                        },
                    ]
                }
            },
            False,
        ),
        ({"PolicyDocument": "not JSON"}, False),
    ],
)
def test_private_endpoint_observations_and_policy(policy_fields, full_access):
    inventory = {"count": 1, "resources": [{}]}
    prefix = f"com.amazonaws.{EAST}."
    result = fact(
        "3.9",
        {
            (ENIS, EAST): [{"VpcId": "vpc-live"}],
            (ENDPOINTS, EAST): [
                {
                    "VpcId": "vpc-live",
                    "VpcEndpointId": "vpce-api",
                    "VpcEndpointType": "Interface",
                    "ServiceName": prefix + "ecr.api",
                    **policy_fields,
                },
                {"VpcId": "vpc-empty", "VpcEndpointId": "vpce-ignored"},
            ],
            ("inventory/ecr_repositories", EAST): inventory,
            ("inventory/s3_buckets", "global"): inventory,
            ("inventory/sqs_queues", WEST): inventory,
        },
    )
    assert {row["vpc"] for row in result["rows"]} == {"vpc-live"}
    by_kind = {}
    for row in result["rows"]:
        by_kind.setdefault(row["kind"], []).append(row)
    assert {row["values"]["service"] for row in by_kind["endpoint_service_in_use"]} == {
        prefix + service for service in ("s3", "ecr.api", "ecr.dkr", "sts")
    }
    assert {row["values"]["service"] for row in by_kind["endpoint_service_missing"]} == {
        prefix + service for service in ("s3", "ecr.dkr", "sts")
    }
    assert by_kind["private_endpoint"][0]["values"]["endpoint_type"] == "Interface"
    assert ("endpoint_full_access_policy" in by_kind) is full_access
    assert ("inventory/s3_buckets", "global") in next(
        row["evidence_keys"]
        for row in by_kind["endpoint_service_missing"]
        if row["values"]["service"].endswith(".s3")
    )


FULL_SNAPSHOT_SERVICES = {
    "kms": ("kms/keys", [{"KeyId": "key-a", "KeyManager": "CUSTOMER"}]),
    "ssm": ("ssm/parameters", [{"Name": "/app/config", "Type": "String"}]),
    "logs": (
        "cloudwatch/metric_filters",
        [{"filterName": "test-filter", "logGroupName": "/aws/lambda/app"}],
    ),
}


def test_endpoint_usage_cites_full_snapshot_evidence_and_needs_no_sts_source():
    sources = {
        (ENIS, EAST): [{"VpcId": "vpc-a"}],
        (ENIS, WEST): [{"VpcId": "vpc-b"}],
        (ENDPOINTS, EAST): [],
        (ENDPOINTS, WEST): [],
        ("ssm/parameters", WEST): [],
        ("cloudwatch/metric_filters", WEST): [],
        **{(key, EAST): data for key, data in FULL_SNAPSHOT_SERVICES.values()},
    }
    result = fact("3.9", sources)
    expected = {
        (EAST, f"com.amazonaws.{EAST}.{service}"): {(ENIS, EAST), (key, EAST)}
        for service, (key, _) in FULL_SNAPSHOT_SERVICES.items()
    }
    expected.update(
        {(region, f"com.amazonaws.{region}.sts"): {(ENIS, region)} for region in (EAST, WEST)}
    )
    for kind in ("endpoint_service_in_use", "endpoint_service_missing"):
        usage = {
            (row["region"], row["values"]["service"]): set(row["evidence_keys"])
            for row in result["rows"]
            if row["kind"] == kind
        }
        assert usage == {
            (region, service): refs | ({(ENDPOINTS, region)} if kind.endswith("missing") else set())
            for (region, service), refs in expected.items()
        }
    for row in result["rows"]:
        if row["kind"] == "endpoint_service_in_use" and row["values"]["service"].endswith(".sts"):
            assert row["values"]["always_available"] is True
    service_keys = {key for key, _ in FULL_SNAPSHOT_SERVICES.values()} | {
        "inventory/kms_keys",
        "inventory/ssm_parameters",
        "inventory/logs_log_groups",
        "inventory/sts",
    }
    assert {
        row["region"]: set(row["values"]["unknown"]) & service_keys for row in result["coverage"]
    } == {EAST: set(), WEST: {"kms/keys", "cloudwatch/metric_filters"}}


@pytest.mark.parametrize(
    ("fields", "hint"),
    [
        ({"Tags": [{"Key": "Name", "Value": "Example_VPC"}]}, "Name=Example_VPC"),
        ({"Name": "product-lab"}, "Name=product-lab"),
        ({"Tags": [{"Key": "Environment", "Value": "sandbox"}]}, "Environment=sandbox"),
        ({}, ""),
    ],
)
def test_unclassified_environment_preserves_examined_hint(fields, hint):
    (row,) = fact("3.10", {(VPCS, EAST): [{"VpcId": "vpc-a", **fields}]})["rows"]
    assert row["values"] == {"environment": "unclassified", "hint": hint}
    assert row["evidence_keys"] == ((VPCS, EAST),)


def test_environment_inferences_join_peering_and_shared_transit_attachments():
    sides = {
        "RequesterVpcInfo": {"VpcId": "vpc-prod", "Region": EAST},
        "AccepterVpcInfo": {"VpcId": "vpc-west", "Region": WEST},
    }
    sources = {
        (VPCS, EAST): [
            {"VpcId": "vpc-prod", "Tags": [{"Key": "Stage", "Value": "PrD"}]},
            {"VpcId": "vpc-dev", "Name": "core-DEVELOPMENT-east"},
            {"VpcId": "vpc-unknown", "Name": "product-lab"},
            {"VpcId": "vpc-test", "Name": "application-preprod"},
        ],
        (VPCS, WEST): [{"VpcId": "vpc-west", "Name": "application-QA"}],
        (PEERS, EAST): [
            {"VpcPeeringConnectionId": "pcx-active", "Status": {"Code": "active"}, **sides},
            {"VpcPeeringConnectionId": "pcx-deleted", "Status": {"Code": "deleted"}, **sides},
        ],
        (PEERS, WEST): [
            {"VpcPeeringConnectionId": "pcx-active", "Status": {"Code": "active"}, **sides}
        ],
        (ATTACHMENTS, EAST): [
            {
                "VpcId": f"vpc-{suffix}",
                "TransitGatewayId": "tgw-shared",
                "TransitGatewayAttachmentId": f"tgw-attach-{suffix}",
                "State": state,
            }
            for suffix, state in (
                ("prod", "available"),
                ("dev", "available"),
                ("test", "deleted"),
                ("unknown", "available"),
            )
        ],
    }
    rows = fact("3.10", sources)["rows"]
    assert {
        row["vpc"]: row["values"]["environment"] for row in rows if row["kind"] == "vpc_environment"
    } == {
        "vpc-prod": "production",
        "vpc-dev": "development",
        "vpc-west": "test",
        "vpc-test": "test",
        "vpc-unknown": "unclassified",
    }
    flags = [row for row in rows if row["kind"] == "environment_connection"]
    assert {row["values"]["entity"] for row in flags} == {"pcx-active", "tgw-shared"}
    assert len(flags) == 2
    filtered = fact("3.10", sources, region_filter=WEST, vpc_filter="vpc-west")["rows"]
    assert [row["kind"] for row in filtered] == ["vpc_environment", "environment_connection"]
    assert (VPCS, EAST) in filtered[-1]["evidence_keys"]


def test_inspection_distinguishes_empty_list_and_collection_gap():
    sources = {
        (VPCS, EAST): [{"VpcId": "vpc-a"}, {"VpcId": "vpc-b"}],
        (NFW, EAST): [
            {
                "FirewallArn": "firewall-a",
                "VpcId": "vpc-a",
                "SubnetMappings": [{"SubnetId": "subnet-a"}],
            }
        ],
        (DNS, EAST): [{"VpcId": "vpc-b", "FirewallRuleGroupId": "group-b", "Status": "UPDATING"}],
        (VPCS, WEST): [{"VpcId": "vpc-c"}],
        (DNS, WEST): [],
    }
    view = {
        (key, region): (entry(key, region, data), "test") for (key, region), data in sources.items()
    }
    view[NFW, WEST] = (entry(NFW, WEST, None, CollectionStatus.access_denied), "test")
    result = segmentation_fact(ITEM_FACTS["3.11"], view, regions=(EAST, WEST))
    summary = {
        row["vpc"]: (row["values"]["network_firewall"], row["values"]["dns_firewall"])
        for row in result["rows"]
        if row["kind"] == "vpc_inspection"
    }
    assert summary == {"vpc-a": (True, False), "vpc-b": (False, None), "vpc-c": (None, False)}
    assert any(
        row["kind"] == "dns_firewall_association" and row["values"]["state"] == "UPDATING"
        for row in result["rows"]
    )
