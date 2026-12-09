from drystone.core.evidence import CollectionStatus
from drystone.facts.phase_facts import run_fact
from drystone.phases.loader import get_phase
from tests.facts.test_tables import entry

EAST, WEST = "us-east-1", "us-west-2"
ACCOUNT, PEER = "123456789012", "098765432109"
FACT = "drystone.facts.segmentation_connections:external_connections"


def observations(rows, **filters):
    view = {
        (key, region): (entry(key, region, data, status=status), "snapshot")
        for (key, region), (data, status) in rows.items()
    }
    return run_fact(
        FACT, get_phase("phase-3"), view, regions=(EAST, WEST), account_id=ACCOUNT, **filters
    )


def snapshot(*, east, west=None, global_=None):
    return {
        (key, region): (data, CollectionStatus.collected)
        for region, saved in ((EAST, east), (WEST, west or {}), ("global", global_ or {}))
        for key, data in saved.items()
    }


def test_peering_vpn_and_transit_evidence_keep_route_states_and_accounts_separate():
    saved = snapshot(
        east={
            "ec2/vpcs": [{"VpcId": "vpc-local"}],
            "ec2/vpc_peering_connections": [
                {
                    "VpcPeeringConnectionId": "pcx-one",
                    "Status": {"Code": "active"},
                    "RequesterVpcInfo": {"VpcId": "vpc-local", "OwnerId": ACCOUNT, "Region": EAST},
                    "AccepterVpcInfo": {
                        "VpcId": "vpc-remote",
                        "OwnerId": PEER,
                        "Region": WEST,
                        "CidrBlockSet": [{"CidrBlock": "10.20.0.0/16"}],
                    },
                }
            ],
            "ec2/route_tables": [
                {
                    "VpcId": "vpc-local",
                    "RouteTableId": "rtb-vpc",
                    "Routes": [
                        {
                            "DestinationCidrBlock": "10.20.0.0/16",
                            "VpcPeeringConnectionId": "pcx-one",
                            "State": "active",
                        },
                        {
                            "DestinationCidrBlock": "10.30.0.0/16",
                            "GatewayId": "vgw-one",
                            "State": "blackhole",
                        },
                    ],
                }
            ],
            "ec2/transit_gateways": [
                {"TransitGatewayId": "tgw-one", "OwnerId": ACCOUNT, "State": "available"}
            ],
            "ec2/transit_gateway_attachments": [
                {
                    "TransitGatewayAttachmentId": "tgw-attach-local",
                    "TransitGatewayId": "tgw-one",
                    "ResourceType": "vpc",
                    "ResourceId": "vpc-local",
                    "ResourceOwnerId": ACCOUNT,
                    "Association": {
                        "TransitGatewayRouteTableId": "tgw-rtb-one",
                        "State": "associated",
                    },
                },
                {
                    "TransitGatewayAttachmentId": "tgw-attach-remote",
                    "TransitGatewayId": "tgw-one",
                    "ResourceType": "vpc",
                    "ResourceId": "vpc-remote",
                    "ResourceOwnerId": PEER,
                },
            ],
            "ec2/transit_gateway_route_tables": [
                {
                    "TransitGatewayRouteTableId": "tgw-rtb-one",
                    "TransitGatewayId": "tgw-one",
                    "State": "available",
                    "RoutesStatus": "truncated",
                    "Routes": [
                        {
                            "DestinationCidrBlock": "10.20.0.0/16",
                            "Type": "propagated",
                            "State": "active",
                            "TransitGatewayAttachments": [
                                {
                                    "TransitGatewayAttachmentId": "tgw-attach-remote",
                                    "ResourceId": "vpc-remote",
                                    "ResourceType": "vpc",
                                }
                            ],
                        },
                        {"PrefixListId": "pl-blocked", "Type": "static", "State": "blackhole"},
                    ],
                }
            ],
            "ec2/vpn_gateways": [
                {
                    "VpnGatewayId": "vgw-one",
                    "VpcAttachments": [{"VpcId": "vpc-local", "State": "attached"}],
                }
            ],
            "ec2/vpn_connections": [
                {
                    "VpnConnectionId": "vpn-one",
                    "VpnGatewayId": "vgw-one",
                    "CustomerGatewayId": "cgw-one",
                    "State": "available",
                    "Routes": [
                        {
                            "DestinationCidrBlock": "10.30.0.0/16",
                            "Source": "Static",
                            "State": "available",
                        }
                    ],
                    "Options": {
                        "RemoteIpv6NetworkCidr": "2001:db8:1::/48",
                        "TunnelOptions": [{"PreSharedKey": "never-a-fact"}],
                    },
                }
            ],
            "ec2/customer_gateways": [{"CustomerGatewayId": "cgw-one", "IpAddress": "192.0.2.1"}],
        }
    )
    fact = observations(saved, region_filter=EAST, vpc_filter="vpc-local")
    details = str(fact["rows"])
    assert all(
        value in details
        for value in (
            "pcx-one",
            PEER,
            "vpc-remote",
            "vpn-one",
            "192.0.2.1",
            "cgw-one",
            "2001:db8:1::/48",
            "tgw-rtb-one",
            "tgw-attach-remote",
            "pl-blocked",
            "blackhole",
            "truncated",
            "rtb-vpc",
            "10.30.0.0/16",
        )
    )
    assert "never-a-fact" not in details
    tgw_route = next(
        row
        for row in fact["rows"]
        if row["kind"] == "tgw_route" and row["values"]["state"] == "active"
    )
    assert tgw_route["values"]["account"] == PEER
    assert set(tgw_route["evidence_keys"]) == {
        ("ec2/transit_gateway_route_tables", EAST),
        ("ec2/transit_gateway_attachments", EAST),
    }
    assert fact["counts"]["connection_gap"] == 1
    assert not observations(saved, vpc_filter="vpc-remote")["rows"]
    assert not observations(saved, region_filter=WEST)["rows"]
    reversed_saved = dict(reversed(list(saved.items())))
    assert observations(reversed_saved, region_filter=EAST, vpc_filter="vpc-local") == fact


def test_direct_connect_joins_account_wide_gateway_to_confirmed_regional_evidence():
    saved = snapshot(
        east={
            "directconnect/connections": [
                {
                    "connectionId": "dxcon-one",
                    "connectionState": "available",
                    "ownerAccount": ACCOUNT,
                }
            ],
            "directconnect/virtual_interfaces": [
                {
                    "virtualInterfaceId": "dxvif-one",
                    "connectionId": "dxcon-one",
                    "ownerAccount": ACCOUNT,
                    "directConnectGatewayId": "dxgw-one",
                    "customerAddress": "192.0.2.2/30",
                    "routeFilterPrefixes": [{"cidr": "10.60.0.0/16"}],
                    "region": EAST,
                }
            ],
        },
        west={
            "ec2/vpn_gateways": [
                {"VpnGatewayId": "vgw-west", "VpcAttachments": [{"VpcId": "vpc-west"}]}
            ]
        },
        global_={
            "directconnect/gateways": [
                {
                    "directConnectGatewayId": "dxgw-one",
                    "ownerAccount": ACCOUNT,
                    "AssociationsStatus": "collected",
                    "Associations": [
                        {
                            "associationId": "dxassoc-one",
                            "associationState": "associated",
                            "associatedGateway": {
                                "id": "vgw-west",
                                "type": "virtualPrivateGateway",
                                "ownerAccount": ACCOUNT,
                                "region": WEST,
                            },
                            "allowedPrefixesToDirectConnectGateway": [{"cidr": "10.50.0.0/16"}],
                        }
                    ],
                    "AttachmentsStatus": "access_denied",
                }
            ]
        },
    )
    fact = observations(saved, region_filter=EAST, vpc_filter="vpc-west")
    details = str(fact["rows"])
    assert all(
        value in details
        for value in (
            "dxcon-one",
            "dxvif-one",
            "192.0.2.2/30",
            "10.60.0.0/16",
            "vpc-west",
            "dxgw-one",
            "dxassoc-one",
            "10.50.0.0/16",
            "access_denied",
        )
    )
    vif = next(row for row in fact["rows"] if row["kind"] == "dx_interface")
    assert set(vif["evidence_keys"]) == {
        ("directconnect/virtual_interfaces", EAST),
        ("directconnect/gateways", "global"),
        ("ec2/vpn_gateways", WEST),
    }
    assert observations(saved, region_filter=WEST)["counts"]["dx_gateway"] == 1
    assert observations(saved, region_filter=WEST)["counts"].get("dx_connection", 0) == 0
    assert sum(row["kind"] == "dx_gateway" for row in observations(saved)["rows"]) == 1
