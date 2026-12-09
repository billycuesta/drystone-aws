"""Collect regional API and function URL configuration without probing endpoints."""

from drystone.audit.api_exposure_archive import (
    APPSYNC,
    COLLECTOR,
    REST,
    URLS,
    V2,
    project_page,
)
from drystone.collect.aws.network_connections import child, entry
from drystone.collect.base import Collector


def _listed(service, operation, pages):
    rows = []
    for page in pages:
        member, projected = project_page(service, operation, page)
        rows.extend(projected[member])
    return rows


def _child(row, field, service, operation, pages):
    child(row, field, lambda: (_listed(service, operation, pages()), "collected"))


def _rest(ctx, region):
    client = ctx.client("apigateway", region)
    apis = _listed("apigateway", "GetRestApis", client.get_paginator("get_rest_apis").paginate())
    for api in apis:
        _child(
            api,
            "Resources",
            "apigateway",
            "GetResources",
            lambda api_id=api["id"]: client.get_paginator("get_resources").paginate(
                restApiId=api_id, embed=["methods"]
            ),
        )
    return apis


def _v2(ctx, region):
    client = ctx.client("apigatewayv2", region)
    apis = _listed("apigatewayv2", "GetApis", client.get_paginator("get_apis").paginate())
    for api in apis:
        _child(
            api,
            "Routes",
            "apigatewayv2",
            "GetRoutes",
            lambda api_id=api["ApiId"]: client.get_paginator("get_routes").paginate(ApiId=api_id),
        )
        _child(
            api,
            "Integrations",
            "apigatewayv2",
            "GetIntegrations",
            lambda api_id=api["ApiId"]: client.get_paginator("get_integrations").paginate(
                ApiId=api_id
            ),
        )
    return apis


def _urls(ctx, region):
    client = ctx.client("lambda", region)
    functions = _listed(
        "lambda", "ListFunctions", client.get_paginator("list_functions").paginate()
    )
    for function in functions:
        _child(
            function,
            "Urls",
            "lambda",
            "ListFunctionUrlConfigs",
            lambda name=function["FunctionName"]: client.get_paginator(
                "list_function_url_configs"
            ).paginate(FunctionName=name),
        )
    return functions


def _appsync(ctx, region):
    client = ctx.client("appsync", region)
    return _listed(
        "appsync",
        "ListGraphqlApis",
        client.get_paginator("list_graphql_apis").paginate(owner="CURRENT_ACCOUNT"),
    )


class ApiExposureCollector(Collector):
    service = COLLECTOR
    produces = {
        REST: ("apigateway:GET",),
        V2: ("apigateway:GET",),
        URLS: ("lambda:ListFunctions", "lambda:ListFunctionUrlConfigs"),
        APPSYNC: ("appsync:ListGraphqlApis",),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            for key, read in ((REST, _rest), (V2, _v2), (URLS, _urls), (APPSYNC, _appsync)):
                yield entry(ctx, region, key, self.produces[key], read, ctx, region)
