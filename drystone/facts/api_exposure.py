"""Report API entry point and authentication configuration without inferring reachability."""

from collections import Counter
from collections.abc import Mapping

from drystone.audit.api_exposure_archive import APPSYNC, REST, URLS, V2
from drystone.core.evidence import CollectionStatus
from drystone.facts.network_paths.endpoints import records, text
from drystone.facts.segmentation_services import observation

FACT = "drystone.facts.api_exposure:unauthenticated_apis"
SOURCE_KEYS = (REST, V2, URLS, APPSYNC)


def listing(view, region, key):
    source = view.get((key, region))
    if source and source[0].status is CollectionStatus.collected:
        return records(source[0].data)
    return None


def _child(row, field, gaps, name):
    data = records(row.get(field)) if row.get(f"{field}Status") == "collected" else None
    if data is None:
        gaps.append(f"{name} / {field}")
    return data or ()


def _rest_public(row):
    endpoint = row.get("endpointConfiguration")
    types = endpoint.get("types") if isinstance(endpoint, Mapping) else None
    if isinstance(types, (list, tuple)):
        if "PRIVATE" in types:
            return "private"
        if any(kind in types for kind in ("EDGE", "REGIONAL")):
            return "public"
    return "unknown"


def _rest_policy(row):
    if row.get("PolicyPresent") is False:
        return "none"
    # Older snapshots lack the public judgement and cannot establish an answer here.
    public = row.get("PolicyPublic")
    if public == "yes":
        return "open"
    if public == "no" and row.get("PolicyRestricted") is True:
        return "restricted"
    return "unknown"


def _v2_public(row):
    if row.get("ProtocolType") not in ("HTTP", "WEBSOCKET"):
        return "unknown"
    enabled = row.get("DisableExecuteApiEndpoint")
    return "public" if enabled is False else "disabled" if enabled is True else "unknown"


def _appsync_public(row):
    visibility = row.get("visibility")
    return (
        "public" if visibility == "GLOBAL" else "private" if visibility == "PRIVATE" else "unknown"
    )


def _kind(key, row):
    if key == V2 and row.get("ProtocolType") == "WEBSOCKET":
        return "websocket"
    return {REST: "rest", V2: "http", URLS: "lambda", APPSYNC: "appsync"}[key]


def _appsync_auth(row):
    providers = records(row.get("additionalAuthenticationProviders")) or ()
    primary = text(row.get("authenticationType"))
    additional = {p["authenticationType"] for p in providers if text(p.get("authenticationType"))}
    return ((primary,) if primary else ()) + tuple(sorted(additional - {primary}))


def entry_points(view, region, url_gaps):
    def point(key, row, resource, name, status):
        return observation(
            "api_entry_point",
            region,
            "",
            ((key, region),),
            resource=resource,
            name=name,
            surface=_kind(key, row),
            status=status,
            public={"public": True, "unknown": None}.get(status, False),
            resource_kind="compute" if key == URLS else "edge",
            exposure="none" if status in ("private", "disabled") else "apparent",
            admin_ports=(),
            data_ports=(),
        )

    for api in listing(view, region, REST) or ():
        if ident := text(api.get("id")):
            yield point(REST, api, ident, text(api.get("name")), _rest_public(api))
    for api in listing(view, region, V2) or ():
        if ident := text(api.get("ApiId")):
            yield point(V2, api, ident, text(api.get("Name")), _v2_public(api))
    for function in listing(view, region, URLS) or ():
        for url in _child(function, "Urls", url_gaps, text(function.get("FunctionName")) or URLS):
            if ident := text(url.get("FunctionUrl")):
                yield point(URLS, url, ident, text(url.get("FunctionArn")), "public")
    for api in listing(view, region, APPSYNC) or ():
        if ident := text(api.get("apiId")):
            yield point(APPSYNC, api, ident, text(api.get("name")), _appsync_public(api))


def _route_label(api, route):
    method, _, path = route.partition(" ")
    # Scope HTTP paths to their API instead of rendering them as standalone paths.
    return f"{api}{path} [{method}]" if path.startswith("/") else f"{api} {route}"


def _rest_routes(api, gaps):
    ident = text(api.get("id"))
    if not ident:
        gaps.append(REST)
        return
    policy = _rest_policy(api)
    public = _rest_public(api)
    if public == "public" and api.get("disableExecuteApiEndpoint") is True:
        public = "disabled"
    status = (
        public
        if public != "public"
        else policy
        if policy in ("unknown", "restricted")
        else "unauthenticated"
    )
    for res in _child(api, "Resources", gaps, ident):
        path = text(res.get("path"))
        methods = records(res.get("resourceMethods"))
        if not path or methods is None:
            gaps.append(f"{ident} / Resources")
            continue
        for method in methods:
            if not (verb := text(method.get("httpMethod"))):
                continue
            integration = method.get("methodIntegration")
            if not isinstance(integration, Mapping):
                integration = {}
            integration_type = text(integration.get("type"))
            preflight = verb == "OPTIONS" and integration_type == "MOCK"
            if not preflight and (
                method.get("authorizationType") != "NONE"
                or method.get("apiKeyRequired") is not False
            ):
                continue
            yield dict(
                resource=_route_label(ident, f"{verb} {path}"),
                status="cors_preflight" if preflight else status,
                policy=policy,
                target=text(integration.get("uri")),
                integration_type=integration_type,
            )


def _v2_routes(api, gaps):
    ident = text(api.get("ApiId"))
    if not ident:
        gaps.append(V2)
        return
    integrations = {
        row["IntegrationId"]: row
        for row in _child(api, "Integrations", gaps, ident)
        if text(row.get("IntegrationId"))
    }
    public = _v2_public(api)
    for route in _child(api, "Routes", gaps, ident):
        if route.get("AuthorizationType") != "NONE" or not (key := text(route.get("RouteKey"))):
            continue
        target = text(route.get("Target"))
        integration = integrations.get(target.removeprefix("integrations/"), {}) if target else {}
        yield dict(
            resource=_route_label(ident, key),
            status="unauthenticated" if public == "public" else public,
            target=text(integration.get("IntegrationUri")) or target,
            integration_type=text(integration.get("IntegrationType")),
        )


def _functions(function, gaps):
    name = text(function.get("FunctionName"))
    if not name:
        gaps.append(URLS)
        return
    for url in _child(function, "Urls", gaps, name):
        if url.get("AuthType") == "NONE" and (arn := text(url.get("FunctionArn"))):
            yield dict(
                resource=name,
                status="unauthenticated",
                target=arn,
                url=text(url.get("FunctionUrl")),
            )


def _graphql(api, gaps):
    if ident := text(api.get("apiId")):
        yield dict(
            resource=ident,
            name=text(api.get("name")),
            status="settings_only",
            auth=_appsync_auth(api),
        )
    else:
        gaps.append(APPSYNC)


_READERS = {REST: _rest_routes, V2: _v2_routes, URLS: _functions, APPSYNC: _graphql}
_ORDER = {
    "unauthenticated": 0,
    "restricted": 1,
    "unknown": 2,
    "private": 3,
    "settings_only": 4,
    "cors_preflight": 5,
    "disabled": 6,
}


def unauthenticated_apis(view, *, regions=None, region_filter=None):
    scope = set(regions) if regions is not None else {r for k, r in view if k in SOURCE_KEYS}
    if region_filter is not None:
        scope &= {region_filter}
    rows, coverage = [], []
    for region in sorted(scope):
        for key, read in _READERS.items():
            ref = (key, region)
            gaps = []
            listing_rows = listing(view, region, key)
            if listing_rows is None:
                gaps.append(key)
            for row in listing_rows or ():
                rows.extend(
                    observation("api_auth", region, "", (ref,), surface=_kind(key, row), **values)
                    for values in read(row, gaps)
                )
            coverage.extend(
                observation("coverage", region, "", (ref,) if ref in view else (), unknown=(gap,))
                for gap in sorted(set(gaps))
            )
    rows.sort(
        key=lambda row: (
            _ORDER[row["values"]["status"]],
            row["values"]["surface"],
            row["values"]["resource"],
            row["region"],
            row["values"].get("target") or "",
            row["values"].get("url") or "",
        )
    )
    return dict(
        rows=rows, counts=dict(Counter(row["values"]["status"] for row in rows)), coverage=coverage
    )
