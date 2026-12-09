"""Allowlist API configuration pages, excluding payload transformations and secrets."""

from collections.abc import Mapping
from urllib.parse import urlsplit, urlunsplit

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code
from drystone.facts.policy_access import document_public_evidence

COLLECTOR = "api_exposure"
REST = "apigateway/rest_api_access"
V2 = "apigatewayv2/api_access"
URLS = "lambda/function_urls"
APPSYNC = "appsync/graphql_api_access"

# (result member, continuation token, request selectors, row identity)
_OPERATIONS = {
    ("apigateway", "GetRestApis"): ("items", "position", (), "id"),
    ("apigateway", "GetResources"): ("items", "position", ("restApiId",), "id"),
    ("apigatewayv2", "GetApis"): ("Items", "NextToken", (), "ApiId"),
    ("apigatewayv2", "GetRoutes"): ("Items", "NextToken", ("ApiId",), "RouteKey"),
    ("apigatewayv2", "GetIntegrations"): ("Items", "NextToken", ("ApiId",), "IntegrationId"),
    ("lambda", "ListFunctions"): ("Functions", "NextMarker", (), "FunctionName"),
    ("lambda", "ListFunctionUrlConfigs"): (
        "FunctionUrlConfigs",
        "NextMarker",
        ("FunctionName",),
        "FunctionArn",
    ),
    ("appsync", "ListGraphqlApis"): ("graphqlApis", "nextToken", ("owner",), "apiId"),
}
OPERATIONS = frozenset(_OPERATIONS)


def _mapping(value):
    if not isinstance(value, Mapping) or "Error" in value:
        raise MalformedNetworkListing
    return value


def _text(value):
    if not isinstance(value, str) or not value:
        raise MalformedNetworkListing
    return value


def _strings(values):
    if not isinstance(values, list):
        raise MalformedNetworkListing
    return [_text(value) for value in values]


def _flag(row, field, default=None):
    value = row.get(field, default)
    if type(value) is not bool:
        raise MalformedNetworkListing
    return value


def _fields(row, *fields):
    return {field: _text(row[field]) for field in fields if field in row}


def _destination(value):
    # HTTP integration URIs can embed credentials and query parameters; retain only the
    # destination. An AWS integration ARN may contain unresolved stage references.
    uri = _text(value)
    try:
        parts = urlsplit(uri)
        if parts.scheme in ("http", "https"):
            return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))
    except ValueError:
        raise MalformedNetworkListing from None
    return uri


def _integration(row, kind, uri):
    result = {kind: _text(row.get(kind))}
    if uri in row:
        result[uri] = _destination(row[uri])
    return result


def _policy(row):
    if "policy" not in row:
        return dict(PolicyPresent=False, PolicyPublic=None, PolicyRestricted=False)
    public, restricted = document_public_evidence(row["policy"])
    return dict(PolicyPresent=True, PolicyPublic=public, PolicyRestricted=restricted)


def _method(name, row):
    row = _mapping(row)
    result = {
        "httpMethod": _text(name),
        "authorizationType": _text(row.get("authorizationType")),
        "apiKeyRequired": _flag(row, "apiKeyRequired"),
        **_fields(row, "authorizerId"),
    }
    if "methodIntegration" in row:
        result["methodIntegration"] = _integration(
            _mapping(row["methodIntegration"]), "type", "uri"
        )
    return result


def _row(operation, row, identity):
    row = _mapping(row)
    result = {identity: _text(row.get(identity))}
    if operation == "GetRestApis":
        endpoint = _mapping(row.get("endpointConfiguration"))
        result.update(
            _fields(row, "name"),
            **_policy(row),
            endpointConfiguration={"types": _strings(endpoint.get("types"))},
            disableExecuteApiEndpoint=_flag(row, "disableExecuteApiEndpoint", False),
        )
    elif operation == "GetResources":
        result.update(
            path=_text(row.get("path")),
            resourceMethods=[
                _method(name, method)
                for name, method in sorted(_mapping(row.get("resourceMethods", {})).items())
            ],
        )
    elif operation == "GetApis":
        result.update(
            _fields(row, "Name"),
            ProtocolType=_text(row.get("ProtocolType")),
            DisableExecuteApiEndpoint=_flag(row, "DisableExecuteApiEndpoint", False),
        )
    elif operation == "GetRoutes":
        result.update(
            AuthorizationType=_text(row.get("AuthorizationType")),
            **_fields(row, "AuthorizerId", "Target"),
        )
    elif operation == "GetIntegrations":
        result.update(_integration(row, "IntegrationType", "IntegrationUri"))
    elif operation == "ListFunctionUrlConfigs":
        result.update(
            FunctionUrl=_destination(row.get("FunctionUrl")), AuthType=_text(row.get("AuthType"))
        )
        cors = _mapping(row.get("Cors", {}))
        result["Cors"] = {"AllowOrigins": _strings(cors.get("AllowOrigins", []))}
    elif operation == "ListGraphqlApis":
        providers = row.get("additionalAuthenticationProviders", [])
        if not isinstance(providers, list):
            raise MalformedNetworkListing
        result.update(
            name=_text(row.get("name")),
            authenticationType=_text(row.get("authenticationType")),
            visibility=_text(row.get("visibility", "GLOBAL")),
            additionalAuthenticationProviders=[
                {"authenticationType": _text(_mapping(provider).get("authenticationType"))}
                for provider in providers
            ],
        )
    return result


def project_page(service, operation, page):
    member, token, _, identity = _OPERATIONS[service, operation]
    page = _mapping(page)
    rows = page.get(member)
    if not isinstance(rows, list):
        raise MalformedNetworkListing
    # Route keys, function ARNs and other identities are unique within each listing.
    return member, {
        member: [_row(operation, row, identity) for row in rows],
        **_fields(page, token),
    }


def project_archive(service, operation, *, params, response, error, http_status):
    _, token, selectors, _ = _OPERATIONS[service, operation]
    params = {
        field: params[field]
        for field in (*selectors, "Marker" if token == "NextMarker" else token)
        if params and isinstance(params.get(field), str)
    }
    if operation == "GetResources":
        params["embed"] = ["methods"]  # Fixed request for this collector.
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": aws_error_code(code)}, "error"
    try:
        _, projected = project_page(service, operation, response)
    except MalformedNetworkListing:
        return params, None, None, "partial"
    return params, projected, None, "success"
