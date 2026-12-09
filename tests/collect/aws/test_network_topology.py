"""Regional network topology is raw, independent, and non-overlapping evidence."""

from collections.abc import Mapping

import pytest
from botocore.exceptions import ClientError

from drystone.collect.aws import default_collectors, inventory_collectors
from drystone.collect.aws.network_topology import NETWORK_TYPES, NetworkTopologyCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME

EXPECTED = {
    "ec2/vpcs": ("describe_vpcs", "Vpcs", "ec2:DescribeVpcs"),
    "ec2/subnets": ("describe_subnets", "Subnets", "ec2:DescribeSubnets"),
    "ec2/route_tables": ("describe_route_tables", "RouteTables", "ec2:DescribeRouteTables"),
    "ec2/internet_gateways": (
        "describe_internet_gateways",
        "InternetGateways",
        "ec2:DescribeInternetGateways",
    ),
    "ec2/egress_only_internet_gateways": (
        "describe_egress_only_internet_gateways",
        "EgressOnlyInternetGateways",
        "ec2:DescribeEgressOnlyInternetGateways",
    ),
    "ec2/nat_gateways": ("describe_nat_gateways", "NatGateways", "ec2:DescribeNatGateways"),
    "ec2/vpc_peering_connections": (
        "describe_vpc_peering_connections",
        "VpcPeeringConnections",
        "ec2:DescribeVpcPeeringConnections",
    ),
    "ec2/transit_gateways": (
        "describe_transit_gateways",
        "TransitGateways",
        "ec2:DescribeTransitGateways",
    ),
    "ec2/transit_gateway_vpc_attachments": (
        "describe_transit_gateway_vpc_attachments",
        "TransitGatewayVpcAttachments",
        "ec2:DescribeTransitGatewayVpcAttachments",
    ),
    "ec2/vpn_gateways": ("describe_vpn_gateways", "VpnGateways", "ec2:DescribeVpnGateways"),
    "ec2/vpn_connections": (
        "describe_vpn_connections",
        "VpnConnections",
        "ec2:DescribeVpnConnections",
    ),
    "ec2/customer_gateways": (
        "describe_customer_gateways",
        "CustomerGateways",
        "ec2:DescribeCustomerGateways",
    ),
    "ec2/vpc_endpoints": ("describe_vpc_endpoints", "VpcEndpoints", "ec2:DescribeVpcEndpoints"),
}
NON_PAGINATED = {"ec2/vpn_gateways", "ec2/vpn_connections", "ec2/customer_gateways"}


class FakeClient:
    def __init__(self, pages=None, errors=None):
        self.pages = pages or {}
        self.errors = errors or {}
        self.calls = []

    def get_paginator(self, operation):
        self.calls.append((operation, "paginator"))
        return self

    def paginate(self):
        operation = self.calls[-1][0]
        for page in self.pages.get(operation, []):
            if operation in self.errors:
                raise self.errors[operation]
            yield page

    def __getattr__(self, operation):
        def call():
            self.calls.append((operation, "call"))
            if operation in self.errors:
                raise self.errors[operation]
            return self.pages[operation][0]

        return call


class FakeSession:
    def __init__(self, clients):
        self.clients = clients

    def client(self, service_name, region_name, config):
        return self.clients[region_name]


def context(clients, regions=("eu-west-1",)):
    return CollectionContext(
        session=FakeSession(clients),
        account_id="123456789012",
        regions=regions,
        clock=lambda: FIXED_TIME,
    )


def all_pages():
    metadata = {"RequestId": "network-request", "RetryAttempts": 0}
    return {
        operation: [{result_key: [], "ResponseMetadata": metadata}]
        for operation, result_key, _ in EXPECTED.values()
    }


def contains_response_metadata(value):
    if isinstance(value, Mapping):
        return "ResponseMetadata" in value or any(
            contains_response_metadata(child) for child in value.values()
        )
    if isinstance(value, (list, tuple)):
        return any(contains_response_metadata(child) for child in value)
    return False


def test_key_to_iam_action_mapping_is_explicit_and_complete():
    assert NetworkTopologyCollector().produces == {
        key: (action,) for key, (_, _, action) in EXPECTED.items()
    }
    assert set(NETWORK_TYPES) == set(EXPECTED)


def test_default_collector_has_no_key_collisions_with_default_or_inventory():
    collectors = list(default_collectors())
    topology = [
        collector for collector in collectors if isinstance(collector, NetworkTopologyCollector)
    ]
    assert len(topology) == 1
    other_keys = [
        key
        for collector in collectors
        if collector is not topology[0]
        for key in collector.produces
    ]
    inventory_keys = [key for collector in inventory_collectors() for key in collector.produces]
    assert len(other_keys) == len(set(other_keys))
    assert topology[0].produces.keys().isdisjoint(other_keys + inventory_keys)


@pytest.mark.parametrize("key", list(EXPECTED))
def test_resource_type_retains_full_records_from_every_page(key):
    operation, result_key, action = EXPECTED[key]
    first = {"Id": "first", "Nested": {"Attachments": [{"VpcId": "vpc-1"}]}}
    second = {"Id": "second", "Nested": {"Tags": [{"Key": "owner", "Value": "team"}]}}
    pages = all_pages()
    pages[operation] = (
        [{result_key: [first, second]}]
        if key in NON_PAGINATED
        else [{result_key: [first]}, {result_key: [second]}]
    )
    client = FakeClient(pages)
    entries = list(NetworkTopologyCollector().collect(context({"eu-west-1": client})))
    entry = next(entry for entry in entries if entry.key == key)
    assert len(entries) == len(EXPECTED)
    assert entry.region == "eu-west-1"
    assert entry.status is CollectionStatus.collected
    assert entry.model_dump(mode="json")["data"] == [first, second]
    assert entry.api_calls == (action,)
    assert (operation, "call" if key in NON_PAGINATED else "paginator") in client.calls
    assert all(entry.status is CollectionStatus.collected for entry in entries)
    assert all(not contains_response_metadata(entry.data) for entry in entries)


def test_denied_resource_type_does_not_hide_other_types_or_partial_pages():
    pages = all_pages()
    pages["describe_vpcs"] = [{"Vpcs": [{"VpcId": "partial"}]}]
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "DescribeVpcs")
    client = FakeClient(pages, errors={"describe_vpcs": denied})
    entries = list(NetworkTopologyCollector().collect(context({"eu-west-1": client})))
    by_key = {entry.key: entry for entry in entries}
    assert by_key["ec2/vpcs"].status is not CollectionStatus.collected
    assert by_key["ec2/vpcs"].data is None
    assert by_key["ec2/vpcs"].error_code == "AccessDenied"
    assert all(
        entry.status is CollectionStatus.collected
        for key, entry in by_key.items()
        if key != "ec2/vpcs"
    )


def test_failure_on_second_page_discards_first_page():
    class FailingSecondPageClient(FakeClient):
        def paginate(self):
            operation = self.calls[-1][0]
            if operation == "describe_subnets":
                yield {"Subnets": [{"SubnetId": "partial"}]}
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "second page denied"}},
                    "DescribeSubnets",
                )
            yield from super().paginate()

    client = FailingSecondPageClient(all_pages())
    entries = list(NetworkTopologyCollector().collect(context({"eu-west-1": client})))
    subnet = next(entry for entry in entries if entry.key == "ec2/subnets")
    assert subnet.status is CollectionStatus.access_denied
    assert subnet.data is None
    assert subnet.error_code == "AccessDenied"


def test_regions_are_independent_even_when_one_client_fails():
    class FailedSession(FakeSession):
        def client(self, service_name, region_name, config):
            if region_name == "eu-west-1":
                raise RuntimeError("region unavailable")
            return super().client(service_name, region_name, config)

    ctx = context({"us-east-1": FakeClient(all_pages())}, regions=("eu-west-1", "us-east-1"))
    ctx = CollectionContext(
        session=FailedSession(ctx.session.clients),
        account_id=ctx.account_id,
        regions=ctx.regions,
        clock=ctx.clock,
    )
    entries = list(NetworkTopologyCollector().collect(ctx))
    assert len(entries) == 2 * len(EXPECTED)
    assert all(
        entry.status is not CollectionStatus.collected
        for entry in entries
        if entry.region == "eu-west-1"
    )
    assert all(
        entry.status is CollectionStatus.collected
        for entry in entries
        if entry.region == "us-east-1"
    )
