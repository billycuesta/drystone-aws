"""Read CloudFront, WAF associations and API Gateway edge metadata only."""

from drystone.audit.edge_archive import (
    CF,
    DOMAINS,
    DOMAINS_V2,
    EDGE_WAF,
    GLOBAL_COLLECTOR,
    REGIONAL_COLLECTOR,
    REST,
    V2,
    WAF,
    project_page,
)
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.collect.aws.network_connections import child, entry
from drystone.collect.base import GLOBAL_REGION, Collector


def _listed(service, operation, call, **selectors):
    rows, seen, token = [], set(), {}
    while True:
        _, batch, token = project_page(service, operation, call(**selectors, **token))
        rows.extend(batch)
        if not token:
            return rows
        value = next(iter(token.values()))
        if value in seen:
            raise MalformedNetworkListing
        seen.add(value)


def _child(row, field, service, operation, call, **selectors):
    child(row, field, lambda: (_listed(service, operation, call, **selectors), "collected"))


def _distributions(ctx):
    client = ctx.client("cloudfront", GLOBAL_REGION)
    return _listed(
        "cloudfront", "ListDistributions", lambda **params: client.list_distributions(**params)
    )


def _cloudfront_acls(ctx):
    # The global endpoint region for the AWS partition is us-east-1, as required by WAFv2.
    client = ctx.client("wafv2", GLOBAL_REGION)
    return _listed(
        "wafv2", "ListWebACLs", lambda **params: client.list_web_acls(**params), Scope="CLOUDFRONT"
    )


def _regional_acls(ctx, region):
    client = ctx.client("wafv2", region)
    rows = _listed(
        "wafv2", "ListWebACLs", lambda **params: client.list_web_acls(**params), Scope="REGIONAL"
    )
    for row in rows:
        for field, resource_type in (
            ("ALBResources", "APPLICATION_LOAD_BALANCER"),
            ("APIResources", "API_GATEWAY"),
        ):
            _child(
                row,
                field,
                "wafv2",
                "ListResourcesForWebACL",
                lambda **params: client.list_resources_for_web_acl(**params),
                WebACLArn=row["ARN"],
                ResourceType=resource_type,
            )
    return rows


def _rest_domains(ctx, region):
    client = ctx.client("apigateway", region)
    return _listed(
        "apigateway", "GetDomainNames", lambda **params: client.get_domain_names(**params)
    )


def _v2_domains(ctx, region):
    client = ctx.client("apigatewayv2", region)
    return _listed(
        "apigatewayv2", "GetDomainNames", lambda **params: client.get_domain_names(**params)
    )


def _rest_stages(ctx, region):
    client = ctx.client("apigateway", region)
    rows = _listed("apigateway", "GetRestApis", lambda **params: client.get_rest_apis(**params))
    for row in rows:
        _child(
            row,
            "Stages",
            "apigateway",
            "GetStages",
            lambda **params: client.get_stages(**params),
            restApiId=row["id"],
        )
    return rows


def _v2_stages(ctx, region):
    client = ctx.client("apigatewayv2", region)
    rows = _listed("apigatewayv2", "GetApis", lambda **params: client.get_apis(**params))
    for row in rows:
        _child(
            row,
            "Stages",
            "apigatewayv2",
            "GetStages",
            lambda **params: client.get_stages(**params),
            ApiId=row["ApiId"],
        )
    return rows


class GlobalEdgeCollector(Collector):
    service = GLOBAL_COLLECTOR
    scope = "global"
    produces = {
        CF: ("cloudfront:ListDistributions",),
        EDGE_WAF: ("wafv2:ListWebACLs",),
    }

    def collect(self, ctx):
        for key, read in ((CF, _distributions), (EDGE_WAF, _cloudfront_acls)):
            yield entry(ctx, GLOBAL_REGION, key, self.produces[key], read, ctx)


class RegionalEdgeCollector(Collector):
    service = REGIONAL_COLLECTOR
    produces = {
        WAF: ("wafv2:ListWebACLs", "wafv2:ListResourcesForWebACL"),
        DOMAINS: ("apigateway:GET",),
        DOMAINS_V2: ("apigateway:GET",),
        REST: ("apigateway:GET",),
        V2: ("apigateway:GET",),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            for key, read in (
                (WAF, _regional_acls),
                (DOMAINS, _rest_domains),
                (DOMAINS_V2, _v2_domains),
                (REST, _rest_stages),
                (V2, _v2_stages),
            ):
                yield entry(ctx, region, key, self.produces[key], read, ctx, region)
