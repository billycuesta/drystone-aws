"""Collect API metadata over stubbed HTTP and inspect the actual snapshot files."""

import gzip
import json
from functools import partial
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest

from drystone.audit.api_exposure_archive import project_page
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_public_storage import response
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, FixedSession
from tests.facts.test_api_exposure import APPSYNC, REST, URLS, V2


def test_api_reads_paginate_project_and_report_failed_pages(tmp_path):
    seen = []
    markers = {
        "request-template",
        "response-template",
        "stage-value",
        "api-key-value",
        "environment-value",
        "code-location",
        "policy-condition",
    }

    def reply(service, region, request, **_):
        url = urlsplit(request.url)
        q = parse_qs(url.query)
        path = url.path
        seen.append((service, region, path, q))
        if service == "apigateway":
            if path == "/restapis":
                grant = {"Effect": "Allow", "Action": "execute-api:Invoke", "Principal": "*"}
                policy = {
                    "Statement": [
                        grant,
                        {**grant, "Effect": "Deny", "Resource": "policy-condition"},
                    ]
                }
                body = {
                    "item": [
                        {
                            "id": "rest",
                            "endpointConfiguration": {"types": ["REGIONAL"]},
                            "policy": json.dumps(policy),
                        }
                    ]
                }
            else:
                assert path == "/restapis/rest/resources" and q["embed"] == ["methods"]
                if "position" in q:
                    assert q["position"] == ["more"]
                    body = {"item": [{"id": "root", "path": "/"}]}
                else:
                    method = {
                        "authorizationType": "NONE",
                        "apiKeyRequired": False,
                        "methodIntegration": {
                            "type": "HTTP",
                            "uri": (
                                "https://user:api-key-value@backend.example/path?secret=stage-value"
                            ),
                            "requestTemplates": {"application/json": "request-template"},
                            "integrationResponses": {
                                "200": {
                                    "responseTemplates": {"application/json": "response-template"}
                                }
                            },
                        },
                    }
                    body = {
                        "position": "more",
                        "item": [
                            {"id": "res", "path": "/data", "resourceMethods": {"GET": method}}
                        ],
                    }
        elif service == "apigatewayv2":
            if path == "/v2/apis":
                body = {
                    "items": [
                        {
                            "apiId": "v2",
                            "protocolType": "WEBSOCKET",
                            "disableExecuteApiEndpoint": False,
                            "apiKeySelectionExpression": "api-key-value",
                        }
                    ]
                }
            elif path.endswith("/routes"):
                body = (
                    {
                        "items": [
                            {
                                "routeKey": "other",
                                "authorizationType": "CUSTOM",
                                "authorizerId": "auth",
                            }
                        ]
                    }
                    if "nextToken" in q
                    else {
                        "nextToken": "more",
                        "items": [
                            {
                                "routeKey": "$default",
                                "authorizationType": "NONE",
                                "target": "integrations/int",
                            }
                        ],
                    }
                )
            else:
                assert path.endswith("/integrations")
                if "nextToken" in q:
                    return response(
                        request,
                        json.dumps({"message": "stage-value", "__type": "AccessDeniedException"}),
                        403,
                    )
                body = {
                    "nextToken": "more",
                    "items": [
                        {
                            "integrationId": "int",
                            "integrationType": "HTTP_PROXY",
                            "integrationUri": "https://one.example",
                            "requestTemplates": {"test": "request-template"},
                            "requestParameters": {"example": "stage-value"},
                        }
                    ],
                }
        elif service == "lambda":
            if path.endswith("/urls"):
                alias = ":live" if "Marker" in q else ""
                body = {
                    "FunctionUrlConfigs": [
                        {
                            "FunctionArn": f"arn:aws:lambda:{EAST}:{ACCOUNT}:function:fn{alias}",
                            "FunctionUrl": "https://url.example",
                            "AuthType": "NONE",
                            "Cors": {"AllowOrigins": ["*"], "AllowHeaders": ["api-key-value"]},
                        }
                    ]
                }
                if not alias:
                    body["NextMarker"] = "more"
            else:
                body = {
                    "Functions": [
                        {
                            "FunctionName": "fn",
                            "Environment": {"Variables": {"SECRET": "environment-value"}},
                            "Code": {"Location": "code-location"},
                        }
                    ]
                }
        else:
            assert (
                service == "appsync"
                and path == "/v1/apis"
                and q.get("owner") == ["CURRENT_ACCOUNT"]
            )
            api = {
                "apiId": "other" if "nextToken" in q else "gql",
                "name": "graphql",
                "visibility": "GLOBAL",
                "authenticationType": "API_KEY",
                "additionalAuthenticationProviders": [
                    {
                        "authenticationType": "OPENID_CONNECT",
                        "openIDConnectConfig": {"issuer": "api-key-value"},
                    }
                ],
            }
            body = {"graphqlApis": [api]}
            if "nextToken" not in q:
                body["nextToken"] = "more"
        return response(request, json.dumps(body))

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for service in ("apigateway", "apigatewayv2", "lambda", "appsync"):
        client = clients[service, EAST] = session.client(service, region_name=EAST)
        client.meta.events.register("before-send", partial(reply, service, EAST))
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=(EAST,))
    collectors = [c for c in default_collectors() if set(c.produces) & {REST, V2, URLS, APPSYNC}]
    assert collectors, "missing API exposure collectors"
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert all(region != WEST for _, region, _, _ in seen)
    assert len(seen) == 13
    (rest,) = _saved(root, REST)["data"]
    assert rest["PolicyPresent"] is True
    assert rest["PolicyPublic"] == "yes"
    assert rest["PolicyRestricted"] is False
    assert "policy" not in rest and "PolicyAccess" not in rest
    assert [r["path"] for r in rest["Resources"]] == ["/data", "/"]
    assert (
        rest["Resources"][0]["resourceMethods"][0]["methodIntegration"]["uri"]
        == "https://backend.example/path"
    )
    (v2,) = _saved(root, V2)["data"]
    assert [r["RouteKey"] for r in v2["Routes"]] == ["$default", "other"]
    assert v2["IntegrationsStatus"] == "access_denied" and "Integrations" not in v2
    (fn,) = _saved(root, URLS)["data"]
    assert len(fn["Urls"]) == 2 and fn["Urls"][0]["Cors"] == {"AllowOrigins": ["*"]}
    assert len(_saved(root, APPSYNC)["data"]) == 2
    archives = list(root.rglob("*.json.gz"))
    assert len(archives) == len(seen)
    for p in [*archives, *root.rglob("*.json"), *root.rglob("*.jsonl")]:
        content = gzip.decompress(p.read_bytes()).decode() if p.suffix == ".gz" else p.read_text()
        assert not {marker for marker in markers if marker in content}, p


GRANT = {"Effect": "Allow", "Action": "execute-api:Invoke", "Principal": "*"}
DENY = {**GRANT, "Effect": "Deny"}


@pytest.mark.parametrize(
    ("statements", "public", "restricted"),
    [
        ([{**GRANT, "Principal": "123456789012"}, DENY], "no", True),
        ([DENY], "no", False),
        (
            [{**GRANT, "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-example"}}}],
            "unknown",
            False,
        ),
        (
            [{**GRANT, "Principal": "123456789012"}, {**GRANT, "NotAction": "execute-api:Invoke"}],
            "unknown",
            False,
        ),
    ],
)
def test_rest_policy_projection_keeps_only_derived_signals(statements, public, restricted):
    _, page = project_page(
        "apigateway",
        "GetRestApis",
        {
            "items": [
                {
                    "id": "rest",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "policy": json.dumps({"Statement": statements}),
                }
            ]
        },
    )
    assert page["items"] == [
        {
            "id": "rest",
            "endpointConfiguration": {"types": ["REGIONAL"]},
            "disableExecuteApiEndpoint": False,
            "PolicyPresent": True,
            "PolicyPublic": public,
            "PolicyRestricted": restricted,
        }
    ]
