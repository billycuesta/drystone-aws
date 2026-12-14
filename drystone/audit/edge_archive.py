"""Allowlist edge metadata. Never archive origin headers, WAF rules or stage variables."""

import re
from collections.abc import Mapping

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

CF = "cloudfront/distributions"
EDGE_WAF = "wafv2/cloudfront_web_acls"
WAF = "wafv2/regional_web_acls"
REST = "apigateway/stages"
V2 = "apigatewayv2/stages"
DOMAINS = "apigateway/domain_names"
DOMAINS_V2 = "apigatewayv2/domain_names"
GLOBAL_KEYS = (CF, EDGE_WAF)
GLOBAL_COLLECTOR = "global_edge"
REGIONAL_COLLECTOR = "regional_edge"

# (result member, response token, request token, request selectors)
_OPERATIONS = {
    ("cloudfront", "ListDistributions"): ("Items", "NextMarker", "Marker", ()),
    ("wafv2", "ListWebACLs"): ("WebACLs", "NextMarker", "NextMarker", ("Scope",)),
    ("wafv2", "ListResourcesForWebACL"): (
        "ResourceArns",
        None,
        None,
        ("WebACLArn", "ResourceType"),
    ),
    ("apigateway", "GetRestApis"): ("items", "position", "position", ()),
    ("apigatewayv2", "GetApis"): ("Items", "NextToken", "NextToken", ()),
    ("apigateway", "GetDomainNames"): ("items", "position", "position", ()),
    ("apigatewayv2", "GetDomainNames"): ("Items", "NextToken", "NextToken", ()),
    ("apigateway", "GetStages"): ("item", None, None, ("restApiId",)),
    ("apigatewayv2", "GetStages"): ("Items", "NextToken", "NextToken", ("ApiId",)),
}
_GLOBAL = {("cloudfront", "ListDistributions"), ("wafv2", "ListWebACLs")}
OPERATIONS = frozenset(
    [(GLOBAL_COLLECTOR, *pair) for pair in _GLOBAL]
    + [(REGIONAL_COLLECTOR, *pair) for pair in _OPERATIONS if pair[0] != "cloudfront"]
)


def _mapping(value):
    if not isinstance(value, Mapping) or "Error" in value:
        raise MalformedNetworkListing
    return value


def _text(value, *, empty=False):
    if not isinstance(value, str) or (not value and not empty):
        raise MalformedNetworkListing
    return value


def _fields(row, *fields):
    return {field: _text(row[field], empty=True) for field in fields if field in row}


def _array(value):
    if not isinstance(value, list):
        raise MalformedNetworkListing
    return value


def _quantified(value):
    row = _mapping(value)
    quantity = row.get("Quantity")
    if type(quantity) is not int or quantity < 0:
        raise MalformedNetworkListing
    items = _array(row.get("Items", []) if quantity == 0 else row.get("Items"))
    if len(items) != quantity:
        raise MalformedNetworkListing
    return items


_S3_WEBSITE = re.compile(r".+\.s3-website[.-][a-z0-9-]+\.amazonaws\.com(?:\.cn)?")


def _origin(row):
    row = _mapping(row)
    domain = _text(row.get("DomainName"))
    result = {
        "Id": _text(row.get("Id")),
        "DomainName": domain,
        **_fields(row, "OriginAccessControlId"),
    }
    if "S3OriginConfig" in row:
        result.update(Type="s3", **_fields(_mapping(row["S3OriginConfig"]), "OriginAccessIdentity"))
    elif "VpcOriginConfig" in row:
        result.update(
            Type="vpc", **_fields(_mapping(row["VpcOriginConfig"]), "OriginProtocolPolicy")
        )
    elif "CustomOriginConfig" in row:
        kind = "s3_website" if _S3_WEBSITE.fullmatch(domain.lower().rstrip(".")) else "custom"
        result.update(
            Type=kind, **_fields(_mapping(row["CustomOriginConfig"]), "OriginProtocolPolicy")
        )
    else:
        raise MalformedNetworkListing
    return result


def _distribution(row):
    enabled = row.get("Enabled")
    if type(enabled) is not bool:
        raise MalformedNetworkListing
    cert = _mapping(row.get("ViewerCertificate", {}))
    viewer_certificate = _fields(
        cert, "MinimumProtocolVersion", "SSLSupportMethod", "ACMCertificateArn"
    )
    if "CloudFrontDefaultCertificate" in cert:
        value = cert["CloudFrontDefaultCertificate"]
        if type(value) is not bool:
            raise MalformedNetworkListing
        viewer_certificate["CloudFrontDefaultCertificate"] = value
    behaviors = {}
    if "DefaultCacheBehavior" in row:
        behaviors["DefaultCacheBehavior"] = _fields(
            _mapping(row["DefaultCacheBehavior"]), "ViewerProtocolPolicy"
        )
    if "CacheBehaviors" in row:
        behaviors["CacheBehaviors"] = [
            _fields(_mapping(item), "PathPattern", "ViewerProtocolPolicy")
            for item in _quantified(row["CacheBehaviors"])
        ]
    return {
        "Id": _text(row.get("Id")),
        "DomainName": _text(row.get("DomainName")),
        "Enabled": enabled,
        **behaviors,
        "WebACLId": _text(row.get("WebACLId", ""), empty=True),
        "Aliases": [_text(alias) for alias in _quantified(row.get("Aliases"))],
        "Origins": [_origin(origin) for origin in _quantified(row.get("Origins"))],
        "ViewerCertificate": viewer_certificate,
    }


def _endpoint_types(row):
    endpoint = _mapping(row.get("endpointConfiguration", {}))
    return {"types": [_text(kind) for kind in _array(endpoint.get("types", []))]}


def _disabled(row, key):
    value = row.get(key, False)
    if type(value) is not bool:
        raise MalformedNetworkListing
    return value


def _row(service, operation, row):
    if operation == "ListResourcesForWebACL":
        return _text(row)
    row = _mapping(row)
    if operation == "ListDistributions":
        return _distribution(row)
    if operation == "ListWebACLs":
        return {key: _text(row.get(key)) for key in ("Name", "ARN")}
    if operation == "GetRestApis":
        return {
            "id": _text(row.get("id")),
            "endpointConfiguration": _endpoint_types(row),
            "disableExecuteApiEndpoint": _disabled(row, "disableExecuteApiEndpoint"),
        }
    if operation == "GetApis":
        return {
            "ApiId": _text(row.get("ApiId")),
            "ProtocolType": _text(row.get("ProtocolType")),
            "DisableExecuteApiEndpoint": _disabled(row, "DisableExecuteApiEndpoint"),
        }
    if operation == "GetStages":
        name = "stageName" if service == "apigateway" else "StageName"
        return {name: _text(row.get(name))}
    if service == "apigateway":
        return {
            "domainName": _text(row.get("domainName")),
            "endpointConfiguration": _endpoint_types(row),
            **_fields(row, "securityPolicy", "certificateArn", "regionalCertificateArn"),
        }
    return {
        "DomainName": _text(row.get("DomainName")),
        "DomainNameConfigurations": [
            _fields(_mapping(config), "SecurityPolicy", "EndpointType", "CertificateArn")
            for config in _array(row.get("DomainNameConfigurations", []))
        ],
    }


def project_page(service, operation, page):
    """Return allowlisted page content, items, and the next request selector."""
    member, response_token, request_token, _ = _OPERATIONS[service, operation]
    page = _mapping(page)
    cloudfront = operation == "ListDistributions"
    if cloudfront:
        page = _mapping(page.get("DistributionList"))
        items = _quantified(page)
    else:
        items = _array(page.get(member))
    next_token = _text(page.get(response_token, ""), empty=True) if response_token else ""
    if cloudfront and page.get("IsTruncated") is not bool(next_token):
        raise MalformedNetworkListing
    rows = [_row(service, operation, row) for row in items]
    projected = {member: rows}
    if next_token:
        projected[response_token] = next_token
    if cloudfront:
        projected = {"DistributionList": dict(projected, **_flag_fields(page))}
    return projected, rows, {request_token: next_token} if next_token else {}


def _flag_fields(page):
    return {"Quantity": page["Quantity"], "IsTruncated": page["IsTruncated"]}


def project_archive(service, operation, *, params, response, error, http_status):
    _, _, request_token, selectors = _OPERATIONS[service, operation]
    params = {
        key: params[key]
        for key in (*selectors, request_token)
        if key and params and isinstance(params.get(key), str)
    }
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": aws_error_code(code)}, "error"
    try:
        projected, _, _ = project_page(service, operation, response)
    except MalformedNetworkListing:
        return params, None, None, "partial"
    return params, projected, None, "success"
