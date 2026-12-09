"""Exercise ELB Query APIs with real botocore clients and stubbed HTTP."""

import json
from functools import partial
from urllib.parse import parse_qs

import boto3
from botocore.awsrequest import AWSResponse

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_network_path_evidence import MARKER
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession


def test_elb_pages_policies_and_failed_child_are_archived_without_unneeded_fields(tmp_path):
    arn = f"arn:aws:elasticloadbalancing:{EAST}:{ACCOUNT}:loadbalancer/net/test/abc"
    replies = {
        ("elbv2", EAST, "DescribeLoadBalancers"): [
            f"<LoadBalancers><member><LoadBalancerArn>{arn}</LoadBalancerArn><Type>network</Type>"
            f"<CanonicalHostedZoneId>{MARKER}</CanonicalHostedZoneId></member></LoadBalancers>"
            "<NextMarker>lb-next</NextMarker>",
            "<LoadBalancers/>",
        ],
        ("elbv2", WEST, "DescribeLoadBalancers"): [
            f"<LoadBalancers><member><LoadBalancerArn>{arn.replace(EAST, WEST)}</LoadBalancerArn>"
            "<Type>application</Type></member></LoadBalancers>"
        ],
        ("elbv2", WEST, "DescribeListeners"): [
            "<Listeners><member><ListenerArn>alb-listener</ListenerArn><Port>80</Port>"
            "<Protocol>HTTP</Protocol></member></Listeners>"
        ],
        ("elbv2", WEST, "DescribeRules"): [
            "<Rules><member><RuleArn>rule-one</RuleArn><Actions><member><Type>forward</Type>"
            "<TargetGroupArn>west-group</TargetGroupArn></member></Actions></member></Rules>"
            "<NextMarker>rules-next</NextMarker>",
            "<Rules/>",
        ],
        ("elbv2", WEST, "DescribeTargetGroups"): [
            "<TargetGroups><member><TargetGroupArn>west-group</TargetGroupArn>"
            "<Protocol>HTTP</Protocol><Port>80</Port></member></TargetGroups>"
        ],
        ("elbv2", WEST, "DescribeTargetHealth"): [
            "<TargetHealthDescriptions><member><Target><Id>i-west</Id><Port>8080</Port>"
            "<AvailabilityZone>us-west-2a</AvailabilityZone></Target>"
            f"<TargetHealth><Description>{MARKER}</Description></TargetHealth>"
            "</member></TargetHealthDescriptions>"
        ],
        ("elbv2", EAST, "DescribeListeners"): [
            "<Listeners><member><ListenerArn>listener-one</ListenerArn><Port>443</Port>"
            "<Protocol>TLS</Protocol><SslPolicy>policy-one</SslPolicy><Certificates><member>"
            "<CertificateArn>certificate-arn</CertificateArn></member></Certificates></member>"
            "</Listeners><NextMarker>listeners-next</NextMarker>",
            "<Listeners/>",
        ],
        ("elbv2", EAST, "DescribeListenerCertificates"): [
            "<Certificates><member><CertificateArn>sni-cert-arn</CertificateArn></member></Certificates>",
        ],
        ("elbv2", EAST, "DescribeSSLPolicies"): [
            "<SslPolicies><member><Name>policy-one</Name><SslProtocols><member>TLSv1</member>"
            "</SslProtocols></member></SslPolicies><NextMarker>policy-next</NextMarker>",
            "<SslPolicies/>",
        ],
        ("elbv2", EAST, "DescribeTargetGroups"): [
            "<TargetGroups><member><TargetGroupArn>group-one</TargetGroupArn></member>"
            "</TargetGroups><NextMarker>groups-next</NextMarker>",
            (
                403,
                f"<ErrorResponse><Error><Code>AccessDenied</Code><Message>{MARKER}</Message>"
                "</Error></ErrorResponse>",
            ),
        ],
        ("elb", EAST, "DescribeLoadBalancers"): [
            "<LoadBalancerDescriptions><member><LoadBalancerName>old</LoadBalancerName>"
            "<ListenerDescriptions><member><Listener><Protocol>HTTPS</Protocol>"
            "<LoadBalancerPort>443</LoadBalancerPort><InstancePort>80</InstancePort>"
            "<InstanceProtocol>HTTP</InstanceProtocol></Listener><PolicyNames><member>classic-policy"
            "</member></PolicyNames></member></ListenerDescriptions><Instances><member>"
            "<InstanceId>i-old</InstanceId></member></Instances></member></LoadBalancerDescriptions>"
            "<NextMarker>classic-next</NextMarker>",
            "<LoadBalancerDescriptions/>",
        ],
        ("elb", WEST, "DescribeLoadBalancers"): ["<LoadBalancerDescriptions/>"],
        ("elb", EAST, "DescribeLoadBalancerPolicies"): [
            "<PolicyDescriptions><member><PolicyName>classic-policy</PolicyName>"
            "<PolicyTypeName>SSLNegotiationPolicyType</PolicyTypeName>"
            "<PolicyAttributeDescriptions><member><AttributeName>Protocol-TLSv1.1</AttributeName>"
            "<AttributeValue>true</AttributeValue></member></PolicyAttributeDescriptions>"
            "</member></PolicyDescriptions>"
        ],
    }
    requests = []

    def respond(service, region, request, **_):
        params = parse_qs(request.body)
        operation = params["Action"][0]
        requests.append((service, region, operation, params))
        reply = replies[service, region, operation].pop(0)
        if isinstance(reply, tuple):
            status, body = reply
        else:
            status = 200
            body = (
                f"<{operation}Response><{operation}Result>{reply}</{operation}Result>"
                f"</{operation}Response>"
            )
        return AWSResponse(request.url, status, {}, Body(body.encode()))

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for service in ("elbv2", "elb"):
        for region in (EAST, WEST):
            client = clients[service, region] = session.client(service, region_name=region)
            client.meta.events.register("before-send", partial(respond, service, region))
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=(EAST, WEST))
    collectors = [c for c in default_collectors() if c.service == "load_balancers"]
    assert collectors, "missing load balancer collector"
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert not any(replies.values())
    assert {params["Marker"][0] for _, _, _, params in requests if "Marker" in params} == {
        "lb-next",
        "listeners-next",
        "policy-next",
        "groups-next",
        "classic-next",
        "rules-next",
    }
    (west,) = _saved(root, "elbv2/load_balancers", WEST)["data"]
    assert west["Listeners"][0]["Rules"][0]["Actions"][0]["TargetGroupArn"] == "west-group"
    assert west["TargetGroups"][0]["Targets"] == [
        {"Target": {"Id": "i-west", "Port": 8080, "AvailabilityZone": "us-west-2a"}}
    ]
    assert MARKER not in json.dumps([west, _archive(root, "elbv2", "DescribeTargetHealth", WEST)])
    (row,) = _saved(root, "elbv2/load_balancers")["data"]
    assert row["TargetGroupsStatus"] == "access_denied" and "TargetGroups" not in row
    (listener,) = row["Listeners"]
    assert listener["Certificates"] == [{"CertificateArn": "certificate-arn"}]
    assert listener["ListenerCertificates"] == [{"CertificateArn": "sni-cert-arn"}]
    assert listener["Policy"][0]["SslProtocols"] == ["TLSv1"]
    (classic,) = _saved(root, "elb/load_balancers")["data"]
    assert classic["Instances"] == [{"InstanceId": "i-old"}]
    assert classic["Policies"][0]["PolicyName"] == "classic-policy"
    pages = _archive(root, "elbv2", "DescribeTargetGroups")
    assert pages[-1]["error"] == {"code": "AccessDenied"}
    assert MARKER not in json.dumps([row, pages, _archive(root, "elbv2", "DescribeLoadBalancers")])
