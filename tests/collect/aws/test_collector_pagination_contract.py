"""Guard collector operation choices against botocore's paginator models."""

import boto3

from drystone.collect.aws.inventory import GLOBAL_TYPES, REGIONAL_TYPES
from drystone.collect.aws.network_topology import NETWORK_TYPES

REGIONAL_DIRECT_KEYS = {"inventory/ec2_addresses"}
NETWORK_DIRECT_KEYS = {
    "ec2/vpn_gateways",
    "ec2/vpn_connections",
    "ec2/customer_gateways",
}


def _operations_by_pagination():
    paginated: dict[str, set[str]] = {}
    direct: dict[str, set[str]] = {"ec2": {"describe_regions"}}

    def add(target, service, operation):
        target.setdefault(service, set()).add(operation)

    for key, (service, operation, _, _) in REGIONAL_TYPES.items():
        add(direct if key in REGIONAL_DIRECT_KEYS else paginated, service, operation)
    for service, operation, _, _ in GLOBAL_TYPES.values():
        add(paginated, service, operation)
    for key, (operation, _, _) in NETWORK_TYPES.items():
        add(direct if key in NETWORK_DIRECT_KEYS else paginated, "ec2", operation)

    for service, operation in (
        ("guardduty", "list_detectors"),
        ("securityhub", "get_enabled_standards"),
    ):
        add(paginated, service, operation)
    for service, operation in (
        ("guardduty", "get_detector"),
        ("securityhub", "describe_hub"),
        ("config", "describe_configuration_recorders"),
        ("config", "describe_configuration_recorder_status"),
        ("inspector2", "batch_get_account_status"),
        ("macie2", "get_macie_session"),
    ):
        add(direct, service, operation)
    return paginated, direct


def test_collector_operations_match_botocore_pagination_capabilities():
    session = boto3.Session(
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    paginated, direct = _operations_by_pagination()
    for service, operations in paginated.items():
        client = session.client(service, region_name="us-east-1")
        for operation in operations:
            assert client.can_paginate(operation), f"{service}.{operation} has no paginator"

    for service, operations in direct.items():
        client = session.client(service, region_name="us-east-1")
        for operation in operations:
            assert not client.can_paginate(operation), (
                f"{service}.{operation} is pageable but called directly"
            )
