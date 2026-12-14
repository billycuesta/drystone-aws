"""Exercise edge collection with real botocore parsers but no AWS calls."""

import gzip
import json
from functools import partial
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_public_storage import response
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST
from tests.facts.test_edge_protection import CF, DOMAINS, DOMAINS_V2, EDGE_WAF, REST, V2, WAF


@pytest.mark.parametrize("fail_cloudfront_page", [False, True])
def test_edge_lists_are_global_or_regional_paginated_and_allowlisted(
    tmp_path, fail_cloudfront_page
):
    seen = []
    waf_arn = f"arn:aws:wafv2:{EAST}:{ACCOUNT}:regional/webacl"
    keys = {CF, WAF, EDGE_WAF, DOMAINS, DOMAINS_V2, REST, V2}
    collectors = [c for c in default_collectors() if set(c.produces) & keys]
    assert {key for c in collectors for key in c.produces} == keys

    def reply(service, region, request, **_):
        url = urlsplit(request.url)
        q = parse_qs(url.query)
        payload = json.loads(request.body or b"{}")
        seen.append((service, region, url.path, q, payload, request.headers.get("X-Amz-Target")))
        if service == "cloudfront":
            assert url.path.endswith("/distribution")
            second = "Marker" in q
            assert not second or q["Marker"] == ["more"]
            if second and fail_cloudfront_page:
                return response(request, "<Error><Code>AccessDenied</Code></Error>", 403)
            next_marker = "" if second else "<NextMarker>more</NextMarker>"
            return response(
                request,
                f"""<DistributionList>
                <IsTruncated>{str(not second).lower()}</IsTruncated>{next_marker}
                <Quantity>1</Quantity><Items><DistributionSummary>
                <Id>{"second" if second else "first"}</Id>
                <DomainName>edge.cloudfront.net</DomainName>
                <Enabled>true</Enabled><WebACLId></WebACLId>
                <Aliases><Quantity>1</Quantity><Items><CNAME>edge.example.test</CNAME></Items></Aliases>
                <Origins><Quantity>1</Quantity><Items><Origin>
                <Id>origin</Id><DomainName>origin.example.test</DomainName>
                <CustomHeaders><Quantity>1</Quantity><Items><OriginCustomHeader>
                <HeaderName>X-Secret</HeaderName><HeaderValue>custom-header-secret-value</HeaderValue>
                </OriginCustomHeader></Items></CustomHeaders>
                <OriginAccessControlId>oac</OriginAccessControlId>
                <CustomOriginConfig><OriginProtocolPolicy>https-only</OriginProtocolPolicy></CustomOriginConfig>
                </Origin></Items></Origins>
                <DefaultCacheBehavior><ViewerProtocolPolicy>https-only</ViewerProtocolPolicy></DefaultCacheBehavior>
                <CacheBehaviors><Quantity>1</Quantity><Items><CacheBehavior>
                <PathPattern>/public/*</PathPattern><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy>
                </CacheBehavior></Items></CacheBehaviors>
                <ViewerCertificate><MinimumProtocolVersion>TLSv1.2_2018</MinimumProtocolVersion>
                <SSLSupportMethod>sni-only</SSLSupportMethod><ACMCertificateArn>cert</ACMCertificateArn>
                </ViewerCertificate></DistributionSummary></Items></DistributionList>""",
            )
        if service == "wafv2":
            target = request.headers["X-Amz-Target"].decode()
            if target.endswith(".ListWebACLs"):
                if payload["Scope"] == "CLOUDFRONT":
                    body = {"WebACLs": [{"Name": "global", "ARN": "global-arn"}]}
                elif "NextMarker" in payload:
                    assert payload["NextMarker"] == "more"
                    body = {
                        "WebACLs": [
                            {
                                "Name": "second",
                                "ARN": f"{waf_arn}/second/abcd",
                            }
                        ]
                    }
                else:
                    body = {
                        "WebACLs": [
                            {
                                "Name": "first",
                                "ARN": f"{waf_arn}/first/abcd",
                            }
                        ],
                        "NextMarker": "more",
                    }
            else:
                assert target.endswith(".ListResourcesForWebACL")
                assert payload["ResourceType"] in ("APPLICATION_LOAD_BALANCER", "API_GATEWAY")
                assert payload["WebACLArn"] != "global-arn"
                if payload["ResourceType"] == "API_GATEWAY" and "/second/" in payload["WebACLArn"]:
                    return response(
                        request,
                        '{"__type":"AccessDeniedException","message":"error-secret-value"}',
                        403,
                    )
                body = {"ResourceArns": [payload["ResourceType"]]}
        elif service == "apigateway":
            if url.path == "/domainnames":
                if "position" in q:
                    assert q["position"] == ["more"]
                    return response(
                        request,
                        '{"__type":"AccessDeniedException","message":"error-secret-value"}',
                        403,
                    )
                body = {
                    "item": [{"domainName": "discard.test", "securityPolicy": "TLS_1_0"}],
                    "position": "more",
                }
            elif url.path == "/restapis":
                body = {"item": [{"id": "rest", "endpointConfiguration": {"types": ["REGIONAL"]}}]}
            else:
                assert url.path == "/restapis/rest/stages"
                body = {
                    "item": [{"stageName": "prod", "variables": {"secret": "stage-secret-value"}}]
                }
        else:
            assert service == "apigatewayv2"
            if url.path == "/v2/domainnames":
                row = {
                    "domainName": "api.test",
                    "domainNameConfigurations": [
                        {
                            "securityPolicy": "TLS_1_2",
                            "endpointType": "REGIONAL",
                            "certificateArn": "cert",
                            "ownershipVerificationCertificateArn": "verification-secret-value",
                        }
                    ],
                }
                body = {"items": [row] if "nextToken" not in q else []}
            elif url.path == "/v2/apis":
                body = {"items": [{"apiId": "http", "protocolType": "HTTP"}]}
            else:
                assert url.path == "/v2/apis/http/stages"
                row = {
                    "stageName": "next" if "nextToken" in q else "$default",
                    "stageVariables": {"secret": "stage-secret-value"},
                }
                body = {"items": [row]}
            if url.path != "/v2/apis" and "nextToken" not in q:
                body["nextToken"] = "more"
        return response(request, json.dumps(body))

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")

    class StubSession:
        def client(self, *, service_name, region_name, **kwargs):
            client = session.client(service_name, region_name=region_name, **kwargs)
            client.meta.events.register("before-send", partial(reply, service_name, region_name))
            return client

    ctx = CollectionContext(StubSession(), ACCOUNT, regions=(EAST, WEST))
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    cf = _saved(root, CF, "global")
    if fail_cloudfront_page:
        assert cf["status"] == "access_denied" and cf["data"] is None
    else:
        assert [r["Id"] for r in cf["data"]] == ["first", "second"]
        saved = cf["data"][0]
        assert saved["DefaultCacheBehavior"] == {"ViewerProtocolPolicy": "https-only"}
        assert saved["CacheBehaviors"] == [
            {"PathPattern": "/public/*", "ViewerProtocolPolicy": "allow-all"}
        ]
        assert saved["Aliases"] == ["edge.example.test"]
        assert saved["Origins"] == [
            {
                "Id": "origin",
                "DomainName": "origin.example.test",
                "OriginAccessControlId": "oac",
                "OriginProtocolPolicy": "https-only",
                "Type": "custom",
            }
        ]
        assert saved["ViewerCertificate"] == {
            "MinimumProtocolVersion": "TLSv1.2_2018",
            "SSLSupportMethod": "sni-only",
            "ACMCertificateArn": "cert",
        }
    assert len([r for r in seen if r[0] == "cloudfront"]) == 2
    assert [r[1] for r in seen if r[4].get("Scope") == "CLOUDFRONT"] == [EAST]
    assert _saved(root, EDGE_WAF, "global")["data"] == [{"Name": "global", "ARN": "global-arn"}]
    assert (
        _saved(root, DOMAINS)["data"] is None and _saved(root, DOMAINS)["status"] == "access_denied"
    )
    assert _saved(root, DOMAINS_V2)["data"][0]["DomainNameConfigurations"] == [
        {"SecurityPolicy": "TLS_1_2", "EndpointType": "REGIONAL", "CertificateArn": "cert"}
    ]
    assert _saved(root, REST)["data"][0]["Stages"] == [{"stageName": "prod"}]
    assert _saved(root, V2)["data"][0]["Stages"] == [
        {"StageName": "$default"},
        {"StageName": "next"},
    ]
    assert _saved(root, WAF)["data"][1]["APIResourcesStatus"] == "access_denied"
    archives = list(root.rglob("*.json.gz"))
    assert len(archives) == len(seen)
    for path in [*archives, *root.rglob("*.json"), *root.rglob("*.jsonl")]:
        content = (
            gzip.decompress(path.read_bytes()).decode()
            if path.suffix == ".gz"
            else path.read_text()
        )
        assert "secret-value" not in content, path
