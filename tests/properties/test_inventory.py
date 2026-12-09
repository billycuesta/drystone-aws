"""Inventory activity is exactly the presence of a non-default resource."""

from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from drystone.core.evidence import EvidenceEntry
from drystone.facts.inventory import propose_inventory

NOW = datetime(2025, 1, 1, tzinfo=UTC)
REGIONS = ("eu-west-1", "us-east-1")


def entry(key, region, data):
    return EvidenceEntry(
        key=key,
        region=region,
        status="collected",
        data=data,
        api_calls=("ec2:DescribeVpcs",),
        collected_at=NOW,
    )


@given(
    st.lists(
        st.tuples(
            st.booleans(),  # default VPC
            st.booleans(),  # non-default VPC
            st.booleans(),  # default subnet
            st.booleans(),  # default SG in any VPC
            st.booleans(),  # non-default instance
            st.booleans(),  # Lambda function
        ),
        min_size=2,
        max_size=2,
    )
)
def test_activity_iff_non_default_resource_and_proposal_is_repeatable(choices):
    enabled = entry(
        "inventory/regions",
        "global",
        [{"RegionName": region, "OptInStatus": "opted-in"} for region in REGIONS],
    )
    entries = []
    expected = []
    for region, (default_vpc, custom_vpc, subnet, group, instance, function) in zip(
        REGIONS, choices, strict=True
    ):
        vpcs = ([{"VpcId": "vpc-default", "IsDefault": True}] if default_vpc else []) + (
            [{"VpcId": "vpc-custom", "IsDefault": False}] if custom_vpc else []
        )
        records = {
            "inventory/ec2_vpcs": vpcs,
            "inventory/ec2_subnets": (
                [{"SubnetId": "subnet-1", "VpcId": "vpc-default", "DefaultForAz": True}]
                if subnet and default_vpc
                else []
            ),
            "inventory/ec2_security_groups": (
                [{"GroupId": "sg-default", "GroupName": "default", "VpcId": "vpc-custom"}]
                if group
                else []
            ),
            "inventory/ec2_instances": [{"InstanceId": "i-123"}] if instance else [],
            "inventory/lambda_functions": [{"FunctionName": "app"}] if function else [],
        }
        entries.extend(
            entry(key, region, {"count": len(items), "resources": items})
            for key, items in records.items()
        )
        if custom_vpc or instance or function:
            expected.append(region)
    proposal = propose_inventory(enabled, entries, [])
    assert proposal.active_regions == tuple(expected)
    assert propose_inventory(enabled, tuple(reversed(entries)), []) == proposal
