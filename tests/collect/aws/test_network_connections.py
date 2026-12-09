"""Exercise the connection APIs over botocore's real HTTP serializers and parsers."""

import json
from functools import partial
from urllib.parse import parse_qs

import boto3
from botocore.awsrequest import AWSResponse

from drystone.audit.raw import SECRET_FIELD_PLACEHOLDER, RawApiRecorder
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_network_path_evidence import MARKER, ec2_page
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession
from tests.facts.test_tables import NOW


def test_connection_allowlist_does_not_change_other_collectors_raw_pages(tmp_path):
    recorder = RawApiRecorder(tmp_path, clock=lambda: NOW, version="test")

    def capture(collector, operation, response):
        recorder.collector = collector
        recorder.capture(
            service="ec2",
            operation=operation,
            region=EAST,
            client_region=EAST,
            endpoint_url=None,
            params={},
            started_at=NOW,
            finished_at=NOW,
            http_status=200,
            response_metadata={},
            response=response,
            error=None,
        )
        return _archive(tmp_path, "ec2", operation)[-1]["response"]

    vpn = capture(
        "ec2",
        "DescribeVpnConnections",
        {
            "VpnConnections": [
                {
                    "VpnConnectionId": "vpn-one",
                    "CustomerGatewayConfiguration": MARKER,
                    "Options": {
                        "TunnelOptions": [
                            {"PreSharedKey": MARKER, "TunnelInsideCidr": "169.254.1.0/30"}
                        ]
                    },
                }
            ]
        },
    )["VpnConnections"][0]
    assert vpn["CustomerGatewayConfiguration"] == SECRET_FIELD_PLACEHOLDER
    assert vpn["Options"]["TunnelOptions"] == [
        {
            "PreSharedKey": SECRET_FIELD_PLACEHOLDER,
            "TunnelInsideCidr": "169.254.1.0/30",
        }
    ]
    attachments = {
        "TransitGatewayAttachments": [
            {
                "TransitGatewayAttachmentId": "tgw-attach-one",
                "Tags": [{"Key": "Name", "Value": "kept"}],
            }
        ]
    }
    assert (
        capture("another_collector", "DescribeTransitGatewayAttachments", attachments)
        == attachments
    )
    projected = capture("network_connections", "DescribeTransitGatewayAttachments", attachments)
    assert projected == {
        "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-one"}]
    }


def test_direct_connect_paginates_and_drops_bgp_secrets(tmp_path):
    requests = []
    replies = {
        (EAST, "DescribeConnections"): [
            {"connections": [{"connectionId": "dxcon-east"}], "nextToken": "connections-next"},
            {"connections": []},
        ],
        (WEST, "DescribeConnections"): [{"connections": []}],
        (EAST, "DescribeVirtualInterfaces"): [
            {
                "virtualInterfaces": [
                    {
                        "virtualInterfaceId": "dxvif-a",
                        "connectionId": "dxcon-east",
                        "directConnectGatewayId": "dxgw-a",
                        "authKey": MARKER,
                        "customerRouterConfig": MARKER,
                        "bgpPeers": [{"authKey": MARKER}],
                    },
                    {"virtualInterfaceId": "dxvif-outside-scope", "region": "us-west-1"},
                ],
                "nextToken": "vifs-next",
            },
            {"virtualInterfaces": [{"virtualInterfaceId": "dxvif-b"}]},
        ],
        (WEST, "DescribeVirtualInterfaces"): [{"virtualInterfaces": []}],
        (EAST, "DescribeDirectConnectGateways"): [
            {
                "directConnectGateways": [{"directConnectGatewayId": "dxgw-a"}],
                "nextToken": "gw-next",
            },
            {"directConnectGateways": []},
        ],
        (EAST, "DescribeDirectConnectGatewayAssociations"): [
            {"directConnectGatewayAssociations": [], "nextToken": "assoc-next"},
            {"directConnectGatewayAssociations": []},
        ],
        (EAST, "DescribeDirectConnectGatewayAttachments"): [
            {"directConnectGatewayAttachments": []}
        ],
    }

    def respond(region, request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        params = json.loads(request.body)
        requests.append((region, operation, params.get("nextToken")))
        if operation in (
            "DescribeDirectConnectGatewayAssociations",
            "DescribeDirectConnectGatewayAttachments",
        ):
            assert params["directConnectGatewayId"] == "dxgw-a"
        reply = replies[region, operation].pop(0)
        return AWSResponse(
            request.url, 200, {"x-amzn-requestid": MARKER}, Body(json.dumps(reply).encode())
        )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for region in (EAST, WEST):
        client = clients["directconnect", region] = session.client(
            "directconnect", region_name=region
        )
        client.meta.events.register("before-send", partial(respond, region))
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=(EAST, WEST))
    collectors = [c for c in default_collectors() if c.service.startswith("direct_connect")]
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert not any(replies.values())
    assert {(region, token) for region, _, token in requests if token} == {
        (EAST, "connections-next"),
        (EAST, "vifs-next"),
        (EAST, "gw-next"),
        (EAST, "assoc-next"),
    }
    vifs = _saved(root, "directconnect/virtual_interfaces")["data"]
    assert [row["virtualInterfaceId"] for row in vifs] == ["dxvif-a", "dxvif-b"]
    assert (
        _saved(root, "directconnect/gateways", "global")["data"][0]["directConnectGatewayId"]
        == "dxgw-a"
    )
    pages = _archive(root, "directconnect", "DescribeVirtualInterfaces")
    for secret in (MARKER, "authKey", "customerRouterConfig", "bgpPeers", "dxvif-outside-scope"):
        assert secret not in json.dumps([vifs, pages])
    assert {
        page["client_region"]
        for page in _archive(root, "directconnect", "DescribeDirectConnectGateways", "global")
    } == {EAST}


def test_ec2_child_listings_distinguish_denial_and_route_truncation(tmp_path):
    route = (
        "<item><destinationCidrBlock>198.51.100.0/24</destinationCidrBlock>"
        "<state>blackhole</state></item>"
    )
    table = "<item><transitGatewayRouteTableId>tgw-rtb-one</transitGatewayRouteTableId></item>"
    config = "<item><serviceId>vpce-svc-one</serviceId></item>"
    operation = "SearchTransitGatewayRoutes"
    route_pages = [
        ec2_page(operation, "routeSet", route, "routes-next").replace(
            "<nextToken>", "<additionalRoutesAvailable>true</additionalRoutesAvailable><nextToken>"
        ),
        ec2_page(operation, "routeSet", route.replace("198.51.100", "192.0.2")).replace(
            "</routeSet>", "</routeSet><additionalRoutesAvailable>true</additionalRoutesAvailable>"
        ),
    ]
    perm = "DescribeVpcEndpointServicePermissions"
    denied = (
        "<Response><Errors><Error><Code>UnauthorizedOperation</Code>"
        f"<Message>{MARKER}</Message></Error></Errors></Response>"
    )
    ec2_replies = {
        "DescribeTransitGatewayAttachments": [
            (200, ec2_page("DescribeTransitGatewayAttachments", "transitGatewayAttachments", ""))
        ],
        "DescribeTransitGatewayRouteTables": [
            (200, ec2_page("DescribeTransitGatewayRouteTables", "transitGatewayRouteTables", table))
        ],
        operation: [(200, page) for page in route_pages],
        "DescribeVpcEndpointServiceConfigurations": [
            (
                200,
                ec2_page(
                    "DescribeVpcEndpointServiceConfigurations", "serviceConfigurationSet", config
                ),
            )
        ],
        perm: [
            (
                200,
                ec2_page(
                    perm, "allowedPrincipals", "<item><principal>*</principal></item>", "perms-next"
                ),
            ),
            (403, denied),
        ],
    }
    requests = {}

    def respond(request, event_name, **_):
        api = event_name.rsplit(".", 1)[-1]
        requests.setdefault(api, []).append(parse_qs(request.body))
        status, reply = ec2_replies[api].pop(0)
        return AWSResponse(request.url, status, {}, Body(reply.encode()))

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    ec2 = session.client("ec2", region_name=EAST)
    ec2.meta.events.register("before-send", respond)
    elb = session.client("elbv2", region_name=EAST)
    arn = f"arn:aws:elasticloadbalancing:{EAST}:{ACCOUNT}:loadbalancer/net/test/abc"
    elb_pages = iter(
        [
            "<LoadBalancers><member>"
            f"<LoadBalancerArn>{arn}</LoadBalancerArn><VpcId>vpc-one</VpcId>"
            f"<DNSName>{MARKER}</DNSName></member></LoadBalancers><NextMarker>lb-next</NextMarker>",
            "<LoadBalancers/>",
        ]
    )

    def respond_elb(request, **_):
        requests.setdefault("ELB", []).append(parse_qs(request.body))
        reply = (
            f"<DescribeLoadBalancersResponse><DescribeLoadBalancersResult>{next(elb_pages)}"
            "</DescribeLoadBalancersResult></DescribeLoadBalancersResponse>"
        )
        return AWSResponse(request.url, 200, {}, Body(reply.encode()))

    elb.meta.events.register("before-send", respond_elb)
    ctx = CollectionContext(
        FixedSession({("ec2", EAST): ec2, ("elbv2", EAST): elb}), ACCOUNT, regions=(EAST,)
    )
    collectors = [c for c in default_collectors() if c.service == "network_connections"]
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert not any(ec2_replies.values())
    assert requests[operation][1]["NextToken"] == ["routes-next"]
    assert requests[operation][0]["Filter.1.Name"] == ["type"]
    assert {requests[operation][0][f"Filter.1.Value.{idx}"][0] for idx in (1, 2)} == {
        "static",
        "propagated",
    }
    tgw = _saved(root, "ec2/transit_gateway_route_tables")["data"][0]
    assert tgw["RoutesStatus"] == "truncated"
    assert [route["State"] for route in tgw["Routes"]] == ["blackhole", "blackhole"]
    pages = _archive(root, "ec2", operation)
    assert pages[-1]["status"] == "partial"
    assert requests[perm][1]["NextToken"] == ["perms-next"]
    config = _saved(root, "ec2/vpc_endpoint_service_configurations")["data"][0]
    assert (
        config["AllowedPrincipalsStatus"] == "access_denied" and "AllowedPrincipals" not in config
    )
    page = _archive(root, "ec2", perm)[-1]
    assert page["error"] == {"code": "UnauthorizedOperation"} and MARKER not in json.dumps(page)
    assert requests["ELB"][1]["Marker"] == ["lb-next"]
    assert _saved(root, "elbv2/endpoint_service_load_balancers")["data"] == [
        {"LoadBalancerArn": arn, "VpcId": "vpc-one"},
    ]
    assert MARKER not in json.dumps(_archive(root, "elbv2", "DescribeLoadBalancers"))
