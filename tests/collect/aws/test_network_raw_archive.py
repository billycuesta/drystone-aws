"""EC2 network topology and inventory raw archive: projections reach disk, dropped members never do.

Reads are served through botocore's before-call hook and collected by the production collectors
inside take_snapshot. Expected kept members follow the evidence built in
collect/aws/network_topology.py and collect/aws/inventory.py. The same synthetic API pages feed both
collectors, so every route is checked against its own collector label.
"""

import gzip
import itertools
import json

import boto3
import pytest
from botocore.awsrequest import AWSResponse

from drystone.audit import network_archive as archive
from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.integrity import verify_snapshot
from drystone.audit.raw import SECRET_FIELD_NAMES, SECRET_FIELD_PLACEHOLDER
from drystone.collect.aws.inventory import REGIONAL_TYPES, RegionalInventoryCollector
from drystone.collect.aws.network_topology import NETWORK_TYPES, NetworkTopologyCollector
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.conftest import FIXED_TIME

REGION = "us-east-1"
ACCOUNT = "123456789012"
VPC = "vpc-0a1b2c3d4e5f60001"
VPC_PEER = "vpc-0a1b2c3d4e5f60002"
SUBNET = "subnet-0a1b2c3d4e5f70001"
ROUTE_TABLE = "rtb-0a1b2c3d4e5f80001"
ROUTE_ASSOCIATION = "rtbassoc-0a1b2c3d4e5f81001"
IGW = "igw-0a1b2c3d4e5f90001"
NAT = "nat-0a1b2c3d4e5fa0001"
EGRESS_ONLY = "eigw-0a1b2c3d4e5fb0001"
TGW = "tgw-0a1b2c3d4e5fc0001"
TGW_ATTACHMENT = "tgw-attach-0a1b2c3d4e5fd0001"
VPC_ENDPOINT = "vpce-0a1b2c3d4e5fe0001"
PEERING = "pcx-0a1b2c3d4e5ff0001"
VPN = "vpn-0a1b2c3d4e5f10001"
VPN_GATEWAY = "vgw-0a1b2c3d4e5f20001"
CUSTOMER_GATEWAY = "cgw-0a1b2c3d4e5f30001"
ELASTIC_IP = "eipalloc-0a1b2c3d4e5f40001"
SECURITY_GROUP = "sg-0a1b2c3d4e5f50001"
VOLUME = "vol-0a1b2c3d4e5f60002"
INSTANCE = "i-0a1b2c3d4e5f00001"

# Topology-only markers: the topology evidence never keeps them.
NEXT_TOKEN = "dropped-topology-next-token-marker"
CUSTOMER_GATEWAY_CONFIG = "dropped-topology-customer-gateway-config-marker"
PRE_SHARED_KEY = "dropped-topology-pre-shared-key-marker"
# Inventory-only markers: the topology evidence keeps them, the inventory evidence never does.
INVENTORY_TAG = "dropped-inventory-tag-marker"
INVENTORY_CIDR = "dropped-inventory-cidr-marker"
INVENTORY_DESCRIPTION = "dropped-inventory-description-marker"
# Every route: response metadata never reaches the archive.
REQUEST_ID = "dropped-response-metadata-request-id-marker"
DENIAL_MARKER = "dropped-denial-message-marker"

POLICY_DOCUMENT = (
    '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject"}]}'
)
TOPOLOGY_TAG = [{"Key": "owner", "Value": "synthetic-topology-tag"}]
INVENTORY_TAGS = [{"Key": "owner", "Value": INVENTORY_TAG}]
VPC_ROW = {
    "VpcId": VPC,
    "IsDefault": False,
    "CidrBlock": INVENTORY_CIDR,
    "State": "available",
    "OwnerId": ACCOUNT,
    "Tags": INVENTORY_TAGS,
}
PEER_ROW = {
    "VpcId": VPC_PEER,
    "IsDefault": True,
    "CidrBlock": "10.30.0.0/16",
    "State": "available",
    "OwnerId": ACCOUNT,
    "Tags": INVENTORY_TAGS,
}
VPN_CONNECTION = {
    "VpnConnectionId": VPN,
    "State": "available",
    "Type": "ipsec.1",
    "CustomerGatewayId": CUSTOMER_GATEWAY,
    "VpnGatewayId": VPN_GATEWAY,
    "CustomerGatewayConfiguration": CUSTOMER_GATEWAY_CONFIG,
    "Options": {
        "EnableAcceleration": False,
        "TunnelOptions": [{"OutsideIpAddress": "203.0.113.10", "PreSharedKey": PRE_SHARED_KEY}],
    },
    "Tags": TOPOLOGY_TAG,
}


def _page(member, rows, **extra):
    metadata = {"HTTPStatusCode": 200, "RequestId": REQUEST_ID}
    return {member: rows, "ResponseMetadata": metadata, **extra}


# Parsed API pages as botocore returns them. Both collectors read the same operations.
PAGES = {
    "DescribeVpcs": [
        _page("Vpcs", [VPC_ROW], NextToken=NEXT_TOKEN),
        _page("Vpcs", [PEER_ROW]),
    ],
    "DescribeSubnets": [
        _page(
            "Subnets",
            [
                {
                    "SubnetId": SUBNET,
                    "VpcId": VPC,
                    "CidrBlock": INVENTORY_CIDR,
                    "AvailabilityZone": "us-east-1a",
                    "DefaultForAz": False,
                    "MapPublicIpOnLaunch": False,
                    "Tags": INVENTORY_TAGS,
                }
            ],
        )
    ],
    "DescribeRouteTables": [
        _page(
            "RouteTables",
            [
                {
                    "RouteTableId": ROUTE_TABLE,
                    "VpcId": VPC,
                    "Routes": [{"DestinationCidrBlock": INVENTORY_CIDR, "GatewayId": "local"}],
                    "Associations": [
                        {
                            "RouteTableAssociationId": ROUTE_ASSOCIATION,
                            "Main": False,
                            "SubnetId": SUBNET,
                        }
                    ],
                    "Tags": INVENTORY_TAGS,
                }
            ],
        )
    ],
    "DescribeInternetGateways": [
        _page(
            "InternetGateways",
            [
                {
                    "InternetGatewayId": IGW,
                    "OwnerId": ACCOUNT,
                    "Attachments": [{"State": "available", "VpcId": VPC}],
                    "Tags": INVENTORY_TAGS,
                }
            ],
        )
    ],
    "DescribeNatGateways": [
        _page(
            "NatGateways",
            [
                {
                    "NatGatewayId": NAT,
                    "VpcId": VPC,
                    "SubnetId": SUBNET,
                    "State": "available",
                    "NatGatewayAddresses": [
                        {"PrivateIp": "10.20.1.10", "AllocationId": ELASTIC_IP}
                    ],
                    "Tags": INVENTORY_TAGS,
                }
            ],
        )
    ],
    "DescribeEgressOnlyInternetGateways": [
        _page(
            "EgressOnlyInternetGateways",
            [
                {
                    "EgressOnlyInternetGatewayId": EGRESS_ONLY,
                    "Attachments": [{"State": "attached", "VpcId": VPC}],
                    "Tags": TOPOLOGY_TAG,
                }
            ],
        )
    ],
    "DescribeCustomerGateways": [
        _page(
            "CustomerGateways",
            [
                {
                    "CustomerGatewayId": CUSTOMER_GATEWAY,
                    "State": "available",
                    "Type": "ipsec.1",
                    "IpAddress": "198.51.100.20",
                    "BgpAsn": "65000",
                    "Tags": TOPOLOGY_TAG,
                }
            ],
        )
    ],
    "DescribeTransitGateways": [
        _page(
            "TransitGateways",
            [
                {
                    "TransitGatewayId": TGW,
                    "Description": INVENTORY_DESCRIPTION,
                    "State": "available",
                    "Options": {"AmazonSideAsn": 64512, "AutoAcceptSharedAttachments": "disable"},
                    "Tags": TOPOLOGY_TAG,
                }
            ],
        )
    ],
    "DescribeTransitGatewayVpcAttachments": [
        _page(
            "TransitGatewayVpcAttachments",
            [
                {
                    "TransitGatewayAttachmentId": TGW_ATTACHMENT,
                    "TransitGatewayId": TGW,
                    "VpcId": VPC,
                    "SubnetIds": [SUBNET],
                    "State": "available",
                    "Tags": TOPOLOGY_TAG,
                }
            ],
        )
    ],
    "DescribeVpcEndpoints": [
        _page(
            "VpcEndpoints",
            [
                {
                    "VpcEndpointId": VPC_ENDPOINT,
                    "VpcId": VPC,
                    "ServiceName": "com.amazonaws.us-east-1.s3",
                    "VpcEndpointType": "Gateway",
                    "State": "available",
                    "PolicyDocument": POLICY_DOCUMENT,
                    "RouteTableIds": [ROUTE_TABLE],
                    "Tags": TOPOLOGY_TAG,
                }
            ],
        )
    ],
    "DescribeVpcPeeringConnections": [
        _page(
            "VpcPeeringConnections",
            [
                {
                    "VpcPeeringConnectionId": PEERING,
                    "RequesterVpcInfo": {"VpcId": VPC, "CidrBlock": INVENTORY_CIDR},
                    "AccepterVpcInfo": {"VpcId": VPC_PEER, "CidrBlock": "10.30.0.0/16"},
                    "Status": {"Code": "active", "Message": "Active"},
                    "Tags": TOPOLOGY_TAG,
                }
            ],
        )
    ],
    "DescribeVpnConnections": [_page("VpnConnections", [VPN_CONNECTION])],
    "DescribeVpnGateways": [
        _page(
            "VpnGateways",
            [
                {
                    "VpnGatewayId": VPN_GATEWAY,
                    "State": "available",
                    "Type": "ipsec.1",
                    "VpcAttachments": [{"VpcId": VPC, "State": "attached"}],
                    "Tags": TOPOLOGY_TAG,
                }
            ],
        )
    ],
    "DescribeAddresses": [
        _page(
            "Addresses",
            [
                {
                    "AllocationId": ELASTIC_IP,
                    "PublicIp": "198.51.100.10",
                    "Domain": "vpc",
                    "PrivateIpAddress": "10.20.1.10",
                    "InstanceId": INSTANCE,
                    "Tags": INVENTORY_TAGS,
                }
            ],
        )
    ],
    "DescribeSecurityGroups": [
        _page(
            "SecurityGroups",
            [
                {
                    "GroupId": SECURITY_GROUP,
                    "GroupName": "app-sg",
                    "VpcId": VPC,
                    "Description": INVENTORY_DESCRIPTION,
                    "OwnerId": ACCOUNT,
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": INVENTORY_CIDR}],
                        }
                    ],
                    "Tags": INVENTORY_TAGS,
                }
            ],
        )
    ],
    "DescribeVolumes": [
        _page(
            "Volumes",
            [
                {
                    "VolumeId": VOLUME,
                    "Size": 8,
                    "AvailabilityZone": "us-east-1a",
                    "Encrypted": True,
                    "KmsKeyId": "dropped-inventory-kms-marker",
                    "Attachments": [{"InstanceId": INSTANCE, "State": "attached"}],
                    "Tags": INVENTORY_TAGS,
                }
            ],
        )
    ],
}

# Expected kept members per route (recorder label, service, operation), one entry per page.
_VPN_KEPT = {
    **VPN_CONNECTION,
    "CustomerGatewayConfiguration": SECRET_FIELD_PLACEHOLDER,
    "Options": {
        "EnableAcceleration": False,
        "TunnelOptions": [
            {"OutsideIpAddress": "203.0.113.10", "PreSharedKey": SECRET_FIELD_PLACEHOLDER}
        ],
    },
}
EXPECTED = {
    ("ec2", "ec2", "DescribeVpcs"): [{"Vpcs": [VPC_ROW]}, {"Vpcs": [PEER_ROW]}],
    ("ec2", "ec2", "DescribeVpnConnections"): [{"VpnConnections": [_VPN_KEPT]}],
    ("inventory", "ec2", "DescribeVpcs"): [
        {"Vpcs": [{"VpcId": VPC, "IsDefault": False}]},
        {"Vpcs": [{"VpcId": VPC_PEER, "IsDefault": True}]},
    ],
    ("inventory", "ec2", "DescribeSubnets"): [
        {"Subnets": [{"SubnetId": SUBNET, "VpcId": VPC, "DefaultForAz": False}]}
    ],
    ("inventory", "ec2", "DescribeRouteTables"): [
        {
            "RouteTables": [
                {
                    "RouteTableId": ROUTE_TABLE,
                    "VpcId": VPC,
                    "Associations": [
                        {
                            "RouteTableAssociationId": ROUTE_ASSOCIATION,
                            "Main": False,
                            "SubnetId": SUBNET,
                        }
                    ],
                }
            ]
        }
    ],
    ("inventory", "ec2", "DescribeInternetGateways"): [
        {
            "InternetGateways": [
                {"InternetGatewayId": IGW, "Attachments": [{"State": "available", "VpcId": VPC}]}
            ]
        }
    ],
    ("inventory", "ec2", "DescribeNatGateways"): [{"NatGateways": [{"NatGatewayId": NAT}]}],
    ("inventory", "ec2", "DescribeAddresses"): [
        {"Addresses": [{"AllocationId": ELASTIC_IP, "PublicIp": "198.51.100.10"}]}
    ],
    ("inventory", "ec2", "DescribeSecurityGroups"): [
        {"SecurityGroups": [{"GroupId": SECURITY_GROUP, "GroupName": "app-sg", "VpcId": VPC}]}
    ],
    ("inventory", "ec2", "DescribeVolumes"): [{"Volumes": [{"VolumeId": VOLUME}]}],
}
for _operation, (_member, _required) in archive.TOPOLOGY_MEMBERS.items():
    if ("ec2", "ec2", _operation) in EXPECTED:
        continue
    EXPECTED[("ec2", "ec2", _operation)] = [{_member: page[_member]} for page in PAGES[_operation]]
for _operation, (_member, _fields, _required) in archive.INVENTORY_MEMBERS.items():
    assert ("inventory", "ec2", _operation) in EXPECTED, _operation

# Markers that must never appear in a route's archive, besides the response-wide ones.
DROPPED = {route: (REQUEST_ID,) for route in EXPECTED}
DROPPED[("ec2", "ec2", "DescribeVpcs")] += (NEXT_TOKEN,)
DROPPED[("ec2", "ec2", "DescribeVpnConnections")] += (CUSTOMER_GATEWAY_CONFIG, PRE_SHARED_KEY)
for route in EXPECTED:
    if route[0] == "inventory":
        DROPPED[route] += (INVENTORY_TAG,)
DROPPED[("inventory", "ec2", "DescribeVpcs")] += (NEXT_TOKEN, INVENTORY_CIDR)
DROPPED[("inventory", "ec2", "DescribeSubnets")] += (INVENTORY_CIDR,)
DROPPED[("inventory", "ec2", "DescribeSecurityGroups")] += (INVENTORY_DESCRIPTION,)
DROPPED[("inventory", "ec2", "DescribeVolumes")] += ("dropped-inventory-kms-marker",)


class HookedSession:
    def __init__(self, session, reply):
        self._session = session
        self._reply = reply

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        client = self._session.client(
            service_name, region_name=region_name, config=config, **kwargs
        )
        client.meta.events.register("before-call.*.*", self._reply)
        return client


def _responder(seen, denied=frozenset()):
    vpc_pages = itertools.cycle(PAGES["DescribeVpcs"])  # topology, then inventory

    def reply(model, **_):
        operation = model.name
        if model.service_model.service_name != "ec2":
            seen.append((model.service_model.service_name, operation))
            denial = {"Error": {"Code": "AccessDenied", "Message": DENIAL_MARKER}}
            return AWSResponse(None, 400, {}, None), denial
        seen.append(("ec2", operation))
        if operation in denied:
            denial = {
                "Error": {"Code": "AccessDenied", "Message": DENIAL_MARKER},
                "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": REQUEST_ID},
            }
            return AWSResponse(None, 400, {}, None), denial
        if operation == "DescribeVpcs":
            return AWSResponse(None, 200, {}, None), next(vpc_pages)
        if operation in PAGES:
            return AWSResponse(None, 200, {}, None), PAGES[operation][0]
        denial = {"Error": {"Code": "AccessDenied", "Message": DENIAL_MARKER}}
        return AWSResponse(None, 400, {}, None), denial

    return reply


def _records(root):
    found = {}
    for path in sorted((root / "raw").rglob("*.json.gz")):
        raw = gzip.decompress(path.read_bytes()).decode()
        record = json.loads(raw)
        key = (record["collector"], record["service"], record["operation"])
        found.setdefault(key, []).append((record, raw))
    return found


def _snapshot(tmp_path, session, collectors, reply):
    ctx = CollectionContext(
        session=HookedSession(session, reply),
        account_id=ACCOUNT,
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    return root


@pytest.fixture(scope="module")
def snapshot(tmp_path_factory):
    session = boto3.Session(
        region_name=REGION, aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    seen = []
    root = _snapshot(
        tmp_path_factory.mktemp("network_archive"),
        session,
        [NetworkTopologyCollector(), RegionalInventoryCollector()],
        _responder(seen),
    )
    return root, seen


def test_every_declared_route_is_read_and_recorded(snapshot):
    root, seen = snapshot
    assert set(EXPECTED) <= set(_records(root))
    assert {("ec2", op) for _, _, op in EXPECTED} <= set(seen)


@pytest.mark.parametrize("route", sorted(EXPECTED))
def test_kept_members_are_exactly_the_evidence_members(snapshot, route):
    root, _ = snapshot
    records = _records(root)[route]
    assert [record["response"] for record, _ in records] == EXPECTED[route]
    for record, _ in records:
        assert record["status"] == "success"
        assert record["error"] is None
        assert record["params"] == {}
        assert record["response_metadata"] == {}


@pytest.mark.parametrize("route", sorted(EXPECTED))
def test_dropped_member_never_reaches_the_route_archive(snapshot, route):
    root, _ = snapshot
    raw_text = "\n".join(raw for _, raw in _records(root)[route])
    for marker in DROPPED[route]:
        assert marker not in raw_text, marker


def test_topology_keeps_tags_and_policy_documents_because_its_evidence_keeps_them(snapshot):
    root, _ = snapshot
    ((record, _),) = _records(root)[("ec2", "ec2", "DescribeVpcEndpoints")]
    (endpoint,) = record["response"]["VpcEndpoints"]
    assert endpoint["PolicyDocument"] == POLICY_DOCUMENT
    assert endpoint["Tags"] == TOPOLOGY_TAG


def test_inventory_drops_tags_descriptions_and_address_ranges(snapshot):
    root, _ = snapshot
    records = _records(root)
    inventory_text = "\n".join(
        raw
        for (collector, _, _), entries in records.items()
        if collector == "inventory"
        for _, raw in entries
    )
    assert INVENTORY_TAG not in inventory_text
    assert INVENTORY_DESCRIPTION not in inventory_text
    assert INVENTORY_CIDR not in inventory_text


@pytest.mark.parametrize(
    ("collector", "operation"),
    [
        (NetworkTopologyCollector, "DescribeVpnGateways"),
        (NetworkTopologyCollector, "DescribeVpcs"),
        (RegionalInventoryCollector, "DescribeAddresses"),
        (RegionalInventoryCollector, "DescribeVpcs"),
    ],
)
def test_access_denied_is_archived_as_a_code_only(tmp_path, session, collector, operation):
    root = _snapshot(tmp_path, session, [collector()], _responder([], denied={operation}))
    ((record, raw),) = _records(root)[(collector.service, "ec2", operation)]
    assert record["status"] == "error"
    assert record["response"] is None
    assert record["error"] == {"code": aws_error_code("AccessDenied")}
    assert DENIAL_MARKER not in raw


@pytest.mark.parametrize(
    ("collector", "operation", "body", "status", "kept"),
    [
        (
            "ec2",
            "DescribeVpcs",
            {"Vpcs": [PEER_ROW], "NextToken": NEXT_TOKEN},
            "success",
            {"Vpcs": [PEER_ROW]},
        ),
        ("ec2", "DescribeVpcs", {}, "success", {"Vpcs": []}),
        ("ec2", "DescribeVpcs", {"Vpcs": "x"}, "partial", None),
        ("ec2", "DescribeVpcs", {"Vpcs": [None]}, "partial", None),
        ("ec2", "DescribeVpcs", ["not", "a", "mapping"], "partial", None),
        ("ec2", "DescribeVpnGateways", {}, "partial", None),
        ("inventory", "DescribeAddresses", {}, "partial", None),
        (
            "inventory",
            "DescribeAddresses",
            {"Addresses": [{"AllocationId": 1}, None]},
            "partial",
            None,
        ),
        (
            "inventory",
            "DescribeVpcs",
            {"Vpcs": [{"VpcId": VPC}]},
            "success",
            {"Vpcs": [{"VpcId": VPC}]},
        ),
    ],
)
def test_malformed_and_odd_replies_follow_the_partial_contract(
    collector, operation, body, status, kept
):
    params, out, error, outcome = archive.project_archive(
        collector, operation, params={}, response=body, error=None, http_status=200
    )
    assert (outcome, out, error, params) == (status, kept, None, {})


def test_inline_error_is_archived_as_a_code_only():
    body = {"Error": {"Code": "UnauthorizedOperation", "Message": DENIAL_MARKER}}
    params, out, error, outcome = archive.project_archive(
        "ec2", "DescribeVpcs", params={"Filters": []}, response=body, error=None, http_status=200
    )
    assert (outcome, out, params) == ("error", None, {})
    assert error == {"code": aws_error_code("UnauthorizedOperation")}


def _pascal(name):
    return "".join(part.capitalize() for part in name.split("_"))


def test_projections_are_pinned_to_the_collector_members():
    topology = {action.split(":")[1]: member for _, member, action in NETWORK_TYPES.values()}
    assert {op: member for op, (member, _) in archive.TOPOLOGY_MEMBERS.items()} == topology
    assert {op for op, (_, required) in archive.TOPOLOGY_MEMBERS.items() if required} == {
        "DescribeCustomerGateways",
        "DescribeVpnConnections",
        "DescribeVpnGateways",
    }
    regional = {
        _pascal(operation): (result_key, fields)
        for service, operation, result_key, fields in REGIONAL_TYPES.values()
        if service == "ec2"
    }
    for operation, (member, fields, _) in archive.INVENTORY_MEMBERS.items():
        assert regional[operation] == (member, fields), operation


def test_vpn_secret_fields_stay_dropped_by_field_name():
    assert {"customergatewayconfiguration", "presharedkey"} <= SECRET_FIELD_NAMES


def test_operations_already_behind_an_adapter_are_not_routed_here():
    assert ("inventory", "ec2", "DescribeInstances") not in archive.OPERATIONS
    assert ("ec2", "ec2", "DescribeLaunchTemplates") not in archive.OPERATIONS
    assert ("ec2", "ec2", "DescribeLaunchTemplateVersions") not in archive.OPERATIONS
