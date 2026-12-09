"""Behavioral tests for the pure inventory proposal."""

from datetime import UTC, datetime

import pytest

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.inventory import propose_inventory

NOW = datetime(2025, 1, 1, tzinfo=UTC)


def entry(key, region, data, status=CollectionStatus.collected):
    return EvidenceEntry(
        key=key,
        region=region,
        status=status,
        data=data,
        api_calls=("ec2:DescribeVpcs",),
        collected_at=NOW,
        **(
            {"error_code": "AccessDenied", "error_message": "denied"}
            if status != "collected"
            else {}
        ),
    )


def enabled(*regions):
    return entry(
        "inventory/regions",
        "global",
        [{"RegionName": name, "OptInStatus": status} for name, status in regions],
    )


def resources(key, region, *items):
    return entry(key, region, {"count": len(items), "resources": list(items)})


def test_enabled_and_not_enabled_regions_are_sorted_and_only_enabled_are_proposed():
    proposal = propose_inventory(
        enabled(
            ("eu-west-1", "opted-in"),
            ("ap-south-1", "not-opted-in"),
            ("us-east-1", "opt-in-not-required"),
        ),
        [resources("inventory/lambda_functions", "eu-west-1", {"FunctionName": "app"})],
        [],
    )
    assert proposal.enabled_regions == ("eu-west-1", "us-east-1")
    assert proposal.not_enabled_regions == ("ap-south-1",)
    assert proposal.active_regions == ("eu-west-1",)
    assert "ap-south-1" not in proposal.regional_counts


def test_default_vpc_and_its_network_defaults_do_not_activate_region():
    region = "us-east-1"
    entries = [
        resources("inventory/ec2_vpcs", region, {"VpcId": "vpc-default", "IsDefault": True}),
        resources(
            "inventory/ec2_subnets",
            region,
            {"SubnetId": "subnet-1", "VpcId": "vpc-default", "DefaultForAz": True},
        ),
        resources(
            "inventory/ec2_internet_gateways",
            region,
            {"InternetGatewayId": "igw-1", "Attachments": [{"VpcId": "vpc-default"}]},
        ),
        resources(
            "inventory/ec2_route_tables",
            region,
            {"RouteTableId": "rtb-1", "VpcId": "vpc-default", "Associations": [{"Main": True}]},
        ),
        resources(
            "inventory/ec2_network_acls",
            region,
            {"NetworkAclId": "acl-1", "VpcId": "vpc-default", "IsDefault": True},
        ),
        resources(
            "inventory/ec2_security_groups",
            region,
            {"GroupId": "sg-1", "VpcId": "vpc-default", "GroupName": "default"},
        ),
    ]
    proposal = propose_inventory(enabled((region, "opt-in-not-required")), entries, [])
    assert proposal.active_regions == ()
    assert proposal.empty_regions == (region,)
    assert proposal.regional_counts[region]["inventory/ec2_subnets"] == 1


@pytest.mark.parametrize(
    "key,record",
    [
        ("inventory/ec2_vpcs", {"VpcId": "vpc-custom", "IsDefault": False}),
        ("inventory/ec2_instances", {"InstanceId": "i-123"}),
        ("inventory/lambda_functions", {"FunctionName": "app"}),
    ],
)
def test_non_default_vpc_instance_or_lambda_activates_region(key, record):
    proposal = propose_inventory(
        enabled(("us-east-1", "opt-in-not-required")),
        [resources(key, "us-east-1", record)],
        [],
    )
    assert proposal.active_regions == ("us-east-1",)


def test_default_security_group_in_custom_vpc_does_not_add_extra_activity():
    proposal = propose_inventory(
        enabled(("us-east-1", "opt-in-not-required")),
        [
            resources(
                "inventory/ec2_security_groups",
                "us-east-1",
                {"VpcId": "vpc-custom", "GroupName": "default"},
            )
        ],
        [],
    )
    assert proposal.empty_regions == ("us-east-1",)


@pytest.mark.parametrize(
    "key,record",
    [
        ("inventory/ec2_network_acls", {"VpcId": "vpc-custom", "IsDefault": True}),
        ("inventory/ec2_route_tables", {"VpcId": "vpc-custom", "Associations": [{"Main": True}]}),
    ],
)
def test_default_network_objects_in_any_vpc_do_not_activate_region(key, record):
    proposal = propose_inventory(
        enabled(("us-east-1", "opt-in-not-required")),
        [resources(key, "us-east-1", record)],
        [],
    )
    assert proposal.empty_regions == ("us-east-1",)


def test_non_main_route_table_activates_region():
    proposal = propose_inventory(
        enabled(("us-east-1", "opt-in-not-required")),
        [
            resources(
                "inventory/ec2_route_tables",
                "us-east-1",
                {"VpcId": "vpc-default", "Associations": []},
            )
        ],
        [],
    )
    assert proposal.active_regions == ("us-east-1",)


def test_active_region_can_also_have_incomplete_inventory():
    proposal = propose_inventory(
        enabled(("us-east-1", "opt-in-not-required")),
        [
            resources("inventory/ec2_instances", "us-east-1", {"InstanceId": "i-1"}),
            entry("inventory/lambda_functions", "us-east-1", None, CollectionStatus.access_denied),
        ],
        [],
    )
    assert proposal.active_regions == ("us-east-1",)
    assert proposal.incomplete_regions == ("us-east-1",)
    assert proposal.empty_regions == ()


def test_non_collected_inventory_is_incomplete_and_never_empty():
    denied = entry("inventory/lambda_functions", "us-east-1", None, CollectionStatus.access_denied)
    proposal = propose_inventory(
        enabled(("us-east-1", "opt-in-not-required")),
        [denied, resources("inventory/ec2_instances", "us-east-1")],
        [],
    )
    assert proposal.incomplete_regions == ("us-east-1",)
    assert proposal.empty_regions == ()
    assert proposal.regional_counts["us-east-1"]["inventory/lambda_functions"] is None
    assert proposal.regional_counts["us-east-1"]["inventory/ec2_instances"] == 0


def test_global_counts_are_kept_separate_from_regional_activity():
    proposal = propose_inventory(
        enabled(("us-east-1", "opt-in-not-required")),
        [],
        [resources("inventory/s3_buckets", "global", {"Name": "bucket"})],
    )
    assert proposal.global_counts == {"inventory/s3_buckets": 1}
    assert proposal.active_regions == ()
    assert proposal.empty_regions == ("us-east-1",)


def test_unavailable_enabled_regions_cannot_be_mistaken_for_no_regions():
    with pytest.raises(ValueError, match="enabled regions"):
        propose_inventory(
            entry("inventory/regions", "global", None, CollectionStatus.access_denied), [], []
        )


def test_declared_count_must_match_resource_identifiers():
    with pytest.raises(ValueError, match="count"):
        propose_inventory(
            enabled(("us-east-1", "opt-in-not-required")),
            [entry("inventory/ec2_instances", "us-east-1", {"count": 2, "resources": []})],
            [],
        )


def test_proposal_includes_non_default_counts_for_default_network_resources():
    region = "us-east-1"
    proposal = propose_inventory(
        enabled((region, "opt-in-not-required")),
        [
            resources(
                "inventory/ec2_vpcs",
                region,
                {"VpcId": "vpc-default", "IsDefault": True},
                {"VpcId": "vpc-custom", "IsDefault": False},
            ),
            resources("inventory/lambda_functions", region, {"FunctionName": "app"}),
        ],
        [],
    )
    assert proposal.non_default_regional_counts[region] == {
        "inventory/ec2_vpcs": 1,
        "inventory/lambda_functions": 1,
    }


def test_every_inventory_key_has_a_human_readable_label():
    from drystone.collect.aws.inventory import inventory_collectors
    from drystone.facts.labels import INVENTORY_LABELS

    keys = {key for collector in inventory_collectors() for key in collector.produces}
    assert keys <= INVENTORY_LABELS.keys()
    assert all(
        INVENTORY_LABELS[key].singular.strip() and INVENTORY_LABELS[key].plural.strip()
        for key in keys
    )
