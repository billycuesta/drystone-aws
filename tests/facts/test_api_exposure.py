from drystone.facts.exposure import ITEM_FACTS, exposure_fact
from tests.facts.test_public_storage import REGION, saved

REST = "apigateway/rest_api_access"
V2 = "apigatewayv2/api_access"
URLS = "lambda/function_urls"
APPSYNC = "appsync/graphql_api_access"


def sources():
    method = {
        "httpMethod": "GET",
        "authorizationType": "NONE",
        "apiKeyRequired": False,
        "methodIntegration": {"type": "HTTP_PROXY", "uri": "https://backend.example/path"},
    }
    rest = [
        {
            "id": name,
            "endpointConfiguration": {"types": [endpoint]},
            "PolicyPresent": policy is not None,
            "PolicyPublic": policy,
            "PolicyRestricted": restricted,
            "ResourcesStatus": "collected",
            "Resources": [
                {
                    "id": "res",
                    "path": "/items",
                    "resourceMethods": [
                        method,
                        {**method, "httpMethod": "POST", "apiKeyRequired": True},
                        {**method, "httpMethod": "DELETE", "authorizationType": "AWS_IAM"},
                    ],
                }
            ],
        }
        for name, endpoint, policy, restricted in (
            ("rest-open", "EDGE", None, False),
            ("rest-wildcard", "REGIONAL", "yes", False),
            ("rest-private", "PRIVATE", None, False),
            ("rest-restricted", "REGIONAL", "no", True),
            ("rest-source", "EDGE", "unknown", False),
            ("rest-unknown", "REGIONAL", "unknown", False),
        )
    ]
    routes = [
        {"RouteKey": "$default", "AuthorizationType": "NONE", "Target": "integrations/int"},
        {"RouteKey": "GET /iam", "AuthorizationType": "AWS_IAM"},
    ]
    v2 = [
        {
            "ApiId": name,
            "ProtocolType": protocol,
            "DisableExecuteApiEndpoint": disabled,
            "Routes": routes,
            "RoutesStatus": "collected",
            "Integrations": [
                {
                    "IntegrationId": "int",
                    "IntegrationType": "AWS_PROXY",
                    "IntegrationUri": "arn:aws:lambda:us-east-1:123456789012:function:backend",
                }
            ],
            "IntegrationsStatus": "collected",
        }
        for name, protocol, disabled in (
            ("http-open", "HTTP", False),
            ("ws-open", "WEBSOCKET", False),
            ("http-disabled", "HTTP", True),
        )
    ]
    urls = [
        {
            "FunctionName": name,
            "UrlsStatus": "collected",
            "Urls": [
                {
                    "FunctionArn": f"arn:aws:lambda:us-east-1:123456789012:function:{name}",
                    "FunctionUrl": f"https://{name}.example",
                    "AuthType": auth,
                }
            ],
        }
        for name, auth in (("fn-open", "NONE"), ("fn-iam", "AWS_IAM"))
    ]
    appsync = [
        {
            "apiId": "api-gql",
            "name": "graphql",
            "authenticationType": "API_KEY",
            "additionalAuthenticationProviders": [{"authenticationType": "AWS_IAM"}],
            "visibility": "GLOBAL",
        }
    ]
    return {
        (key, REGION): rows
        for key, rows in zip((REST, V2, URLS, APPSYNC), (rest, v2, urls, appsync), strict=True)
    }


def test_configuration_distinguishes_public_entry_points_and_anonymous_configuration():
    view = saved(sources())
    fact = exposure_fact(ITEM_FACTS["2.7"], view, regions=[REGION])
    rows = {r["values"]["resource"]: r for r in fact["rows"]}
    assert len(rows) == len(fact["rows"]) == 11
    assert {
        resource for resource, r in rows.items() if r["values"]["status"] == "unauthenticated"
    } == {
        "rest-open/items [GET]",
        "rest-wildcard/items [GET]",
        "http-open $default",
        "ws-open $default",
        "fn-open",
    }
    assert rows["rest-restricted/items [GET]"]["values"]["status"] == "restricted"
    assert rows["rest-source/items [GET]"]["values"]["status"] == "unknown"
    assert rows["rest-unknown/items [GET]"]["values"]["status"] == "unknown"
    assert rows["rest-open/items [GET]"]["values"]["policy"] == "none"
    assert rows["rest-wildcard/items [GET]"]["values"]["policy"] == "open"
    assert rows["rest-private/items [GET]"]["values"]["status"] == "private"
    assert rows["http-disabled $default"]["values"]["status"] == "disabled"
    assert rows["rest-open/items [GET]"]["values"]["target"] == "https://backend.example/path"
    assert rows["http-open $default"]["values"]["target"].endswith(":function:backend")
    assert rows["http-open $default"]["evidence_keys"] == ((V2, REGION),)
    assert rows["api-gql"]["values"]["auth"] == ("API_KEY", "AWS_IAM")
    entries = exposure_fact(ITEM_FACTS["2.1"], view, regions=[REGION])["rows"]
    assert {row["values"]["resource"] for row in entries if row["values"]["public"] is False} == {
        "rest-private",
        "http-disabled",
    }
    assert sum(row["values"]["public"] is True for row in entries) == 10
    assert all(row["values"]["exposure"] != "effective" for row in entries)


def test_rest_policy_restriction_requires_positive_evidence():
    data = sources()
    only_deny, unknown, legacy = data[REST, REGION][:3]
    only_deny.update(PolicyPresent=True, PolicyPublic="no", PolicyRestricted=False)
    unknown.update(PolicyPresent=True, PolicyPublic="unknown", PolicyRestricted=True)
    legacy.update(
        endpointConfiguration={"types": ["REGIONAL"]},
        PolicyPresent=True,
        PolicyAccess="no",
        PolicyRestricted=True,
    )
    del legacy["PolicyPublic"]
    fact = exposure_fact(ITEM_FACTS["2.7"], saved(data), regions=[REGION])
    rows = {r["values"]["resource"]: r["values"] for r in fact["rows"]}
    for api in (only_deny, unknown, legacy):
        assert rows[f"{api['id']}/items [GET]"]["status"] == "unknown"


def test_rest_options_mock_is_listed_as_preflight_and_http_proxy_is_unchanged():
    data = sources()
    for api, integration_type in zip(data[REST, REGION][:2], ("MOCK", "HTTP_PROXY"), strict=True):
        methods = api["Resources"][0]["resourceMethods"]
        methods.append(
            {**methods[0], "httpMethod": "OPTIONS", "methodIntegration": {"type": integration_type}}
        )
    fact = exposure_fact(ITEM_FACTS["2.7"], saved(data), regions=[REGION])
    rows = {r["values"]["resource"]: r["values"] for r in fact["rows"]}
    assert rows["rest-open/items [OPTIONS]"]["status"] == "cors_preflight"
    assert rows["rest-wildcard/items [OPTIONS]"]["status"] == "unauthenticated"
    assert fact["counts"]["cors_preflight"] == 1
    assert fact["counts"]["unauthenticated"] == 6


def test_child_gaps_keep_parent_and_do_not_invent_missing_results():
    data = sources()
    v2 = data[V2, REGION][0]
    v2["RoutesStatus"] = "access_denied"
    del v2["Routes"]
    fact = exposure_fact(ITEM_FACTS["2.7"], saved(data), regions=[REGION])
    assert all("http-open" not in r["values"]["resource"] for r in fact["rows"])
    assert any("http-open" in str(r["values"]["unknown"]) for r in fact["coverage"])
    west = exposure_fact(
        ITEM_FACTS["2.7"], saved(data), regions=[REGION, "us-west-2"], region_filter="us-west-2"
    )
    assert west["rows"] == []
