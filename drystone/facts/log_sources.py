"""Items 9.5 and 9.11: log sources per family, and where logs are sent, from saved configuration.

Reads only the enabled flags, delivery states and destination classes that the log source
collectors keep (drystone/collect/aws/log_sources.py). Destination names, ARNs, formats and
endpoints are never kept, and no log content is read. A source whose logging state is not
saved is unknown, never off. A failed, missing or malformed read is a declared limit for
its region or for the account. Centralization is shown from destination classes only, and
nothing here is proposed as a finding.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from drystone.facts import log_trails as trail_log
from drystone.project.snapshots import RegionalCaptureEvidence

ITEM_SOURCES = "9.5"
ITEM_CENTRAL = "9.11"
ITEMS = (ITEM_SOURCES, ITEM_CENTRAL)
FLOW = "ec2/flow_logs"
ELBV2 = "elbv2/load_balancer_logging"
ELB = "elb/load_balancer_logging"
CLOUDFRONT = "cloudfront/distribution_logging"
CLOUDFRONT_WAF = "wafv2/cloudfront_logging"
WAF = "wafv2/regional_logging"
WAF_ACLS = "wafv2/regional_web_acls"
CLOUDFRONT_ACLS = "wafv2/cloudfront_web_acls"
API = "apigateway/stage_logging"
BUCKET_LOGGING = "s3/bucket_logging"
FUNCTIONS = "lambda/function_logging"
INVENTORY_BUCKETS = "inventory/s3_buckets"
INVENTORY_DISTRIBUTIONS = "inventory/cloudfront_distributions"
REGIONAL_KEYS = (FLOW, ELBV2, ELB, WAF, WAF_ACLS, API, FUNCTIONS)
FULL_GLOBAL_KEYS = (CLOUDFRONT, CLOUDFRONT_WAF, CLOUDFRONT_ACLS, BUCKET_LOGGING)
INVENTORY_GLOBAL_KEYS = (INVENTORY_BUCKETS, INVENTORY_DISTRIBUTIONS)
FAMILIES = ("flow_logs", "load_balancers", "cloudfront", "waf", "api", "buckets", "functions")
FAMILY_KEYS = {
    "flow_logs": (FLOW,),
    "load_balancers": (ELBV2, ELB),
    "cloudfront": (CLOUDFRONT,),
    "waf": (WAF, WAF_ACLS, CLOUDFRONT_WAF, CLOUDFRONT_ACLS),
    "api": (API,),
    "buckets": (BUCKET_LOGGING,),
    "functions": (FUNCTIONS,),
}
GLOBAL = "global"
READABLE = ("collected", "collected_empty")
ON, OFF, UNKNOWN, ERROR, CONFIGURED = "on", "off", "unknown", "error", "configured"
# Classic-only CloudFront and access-only API stages are not "off": only their own log is absent.
NOT_CLASSIC, NO_ACCESS = "not_classic", "no_access"
NOT_LOGGED = (OFF, NOT_CLASSIC, NO_ACCESS)
# Detail codes are translated by the reading layer; any other detail part is data and stays as is.
DETAIL_CODES = ("classic", "not_in_read", "default_group", "custom_group")
DESTINATION_SERVICES = ("logs", "s3", "firehose", "other")
RESOURCE_KINDS = ("vpc", "subnet", "eni")
TRAFFIC = ("ACCEPT", "REJECT", "ALL")


@dataclass(frozen=True)
class Destination:
    service: str  # logs | s3 | firehose | other
    position: str  # own | outside | unflagged


@dataclass(frozen=True)
class Source:
    family: str
    region: str
    identity: str
    state: str
    detail: str
    destinations: tuple[Destination, ...]
    destination_unknown: bool
    sources: tuple[RegionalCaptureEvidence, ...]


@dataclass(frozen=True)
class Limit:
    region: str
    key: str
    status: str


@dataclass(frozen=True)
class Review:
    regions: tuple[str, ...]
    sources: tuple[Source, ...]
    limits: tuple[Limit, ...]
    trails: trail_log.TrailReview


def _status(source: RegionalCaptureEvidence | None) -> str:
    if source is None:
        return "not_collected"
    return source.status if source.status not in READABLE else "malformed"


def _rows(source: RegionalCaptureEvidence | None) -> list[Mapping] | None:
    if source is None or source.status not in READABLE or source.entry is None:
        return None
    data = source.entry.data
    if isinstance(data, Mapping):  # listings keep their rows under "resources"
        data = data.get("resources")
    if not isinstance(data, (list, tuple)) or not all(isinstance(r, Mapping) for r in data):
        return None
    return list(data)


def _read(sources, key: str, region: str, limits: list[Limit]) -> list[Mapping]:
    rows = _rows(sources.get((key, region)))
    if rows is None:
        limits.append(Limit(region, key, _status(sources.get((key, region)))))
        return []
    return rows


def _cite(sources, keys: Iterable[str], region: str) -> tuple[RegionalCaptureEvidence, ...]:
    return tuple(sources[key, region] for key in keys if (key, region) in sources)


def _position(flag: object) -> str:
    return "own" if flag is True else "outside" if flag is False else "unflagged"


def _destination(value: object) -> Destination | None:
    if not isinstance(value, Mapping) or value.get("Service") not in DESTINATION_SERVICES:
        return None
    return Destination(str(value["Service"]), _position(value.get("InAccount")))


def _destinations(values: object) -> tuple[Destination, ...]:
    if not isinstance(values, (list, tuple)):
        return ()
    return tuple(found for value in values if (found := _destination(value)) is not None)


def _on_off(flag: object) -> str:
    return ON if flag is True else OFF if flag is False else UNKNOWN


def _access_state(flag: object, disabled: str) -> str:
    return ON if flag is True else disabled if flag is False else UNKNOWN


def _may_log(state: str) -> bool:
    """A destination is unknown wherever logging is not known to be absent."""
    return state not in NOT_LOGGED


def _name(arn: str) -> str:
    """Resource name from an ARN; the name is the account's own, never a foreign one."""
    return arn.rsplit("/", 2)[-2] if arn.count("/") >= 2 else arn.rsplit("/", 1)[-1]


def _flow_sources(sources, region, limits, out):
    for row in _read(sources, FLOW, region, limits):
        identity = row.get("FlowLogId")
        if not isinstance(identity, str) or not identity:
            limits.append(Limit(region, FLOW, "malformed"))
            continue
        active, delivered = row.get("Active"), row.get("DeliveryOk")
        if active is False:
            state = OFF
        elif active is True and delivered is False:
            state = ERROR
        elif active is True and delivered is True:
            state = ON
        else:
            state = UNKNOWN
        kind = row.get("ResourceKind") if row.get("ResourceKind") in RESOURCE_KINDS else ""
        traffic = row.get("TrafficType") if row.get("TrafficType") in TRAFFIC else ""
        found = _destination(row.get("Destination"))
        out.append(
            Source(
                "flow_logs",
                region,
                identity,
                state,
                " · ".join(part for part in (kind, traffic) if part),
                (found,) if found else (),
                found is None,
                _cite(sources, (FLOW,), region),
            )
        )


def _lb_sources(sources, region, limits, out):
    for row in _read(sources, ELBV2, region, limits):
        arn = row.get("LoadBalancerArn")
        if not isinstance(arn, str) or not arn:
            limits.append(Limit(region, ELBV2, "malformed"))
            continue
        kind = row.get("Type") if isinstance(row.get("Type"), str) else ""
        out.append(
            Source(
                "load_balancers",
                region,
                _name(arn),
                _on_off(row.get("AccessLogsEnabled")),
                kind,
                (),
                _may_log(_on_off(row.get("AccessLogsEnabled"))),
                _cite(sources, (ELBV2,), region),
            )
        )
    for row in _read(sources, ELB, region, limits):
        name = row.get("LoadBalancerName")
        if not isinstance(name, str) or not name:
            limits.append(Limit(region, ELB, "malformed"))
            continue
        out.append(
            Source(
                "load_balancers",
                region,
                name,
                _on_off(row.get("AccessLogEnabled")),
                "classic",
                (),
                _may_log(_on_off(row.get("AccessLogEnabled"))),
                _cite(sources, (ELB,), region),
            )
        )


def _cloudfront_sources(sources, limits, out):
    rows = _read(sources, CLOUDFRONT, GLOBAL, limits)
    listed = set()
    for row in rows:
        identity = row.get("Id")
        if not isinstance(identity, str) or not identity:
            limits.append(Limit(GLOBAL, CLOUDFRONT, "malformed"))
            continue
        listed.add(identity)
        state = _access_state(row.get("LoggingEnabled"), NOT_CLASSIC)
        out.append(
            Source(
                "cloudfront",
                GLOBAL,
                identity,
                state,
                "",
                (),
                _may_log(state),
                _cite(sources, (CLOUDFRONT,), GLOBAL),
            )
        )
    for row in _read(sources, INVENTORY_DISTRIBUTIONS, GLOBAL, limits):
        identity = row.get("Id")
        if isinstance(identity, str) and identity and identity not in listed:
            out.append(
                Source(
                    "cloudfront",
                    GLOBAL,
                    identity,
                    UNKNOWN,
                    "not_in_read",
                    (),
                    True,
                    _cite(sources, (INVENTORY_DISTRIBUTIONS, CLOUDFRONT), GLOBAL),
                )
            )


def _waf_sources(sources, region, family_region, acl_key, log_key, limits, out):
    """An inventoried ACL not listed by logging is off only when the logging read is readable."""
    logged = {}
    readable = _rows(sources.get((log_key, family_region))) is not None
    for row in _read(sources, log_key, family_region, limits):
        arn = row.get("ResourceArn")
        if not isinstance(arn, str) or not arn:
            limits.append(Limit(family_region, log_key, "malformed"))
            continue
        logged[arn] = _destinations(row.get("Destinations"))
    acls = _rows(sources.get((acl_key, family_region)))
    if acls is None:
        limits.append(Limit(family_region, acl_key, _status(sources.get((acl_key, family_region)))))
    cited = _cite(sources, (log_key, acl_key), family_region)
    seen = set()
    for acl in acls or []:
        arn = acl.get("ARN")
        if not isinstance(arn, str) or not arn:
            limits.append(Limit(family_region, acl_key, "malformed"))
            continue
        seen.add(arn)
        name = acl.get("Name") if isinstance(acl.get("Name"), str) else _name(arn)
        out.append(
            Source(
                "waf",
                region,
                name,
                ON if arn in logged else OFF if readable else UNKNOWN,
                "",
                logged.get(arn, ()),
                False,
                cited,
            )
        )
    for arn, destinations in logged.items():
        if arn not in seen:
            out.append(Source("waf", region, _name(arn), ON, "", destinations, False, cited))


def _api_sources(sources, region, limits, out):
    for api in _read(sources, API, region, limits):
        api_id = api.get("ApiId")
        stages = api.get("Stages")
        if not isinstance(api_id, str) or not isinstance(stages, (list, tuple)):
            limits.append(Limit(region, API, "malformed"))
            continue
        kind = api.get("ApiKind") if api.get("ApiKind") in ("rest", "http", "websocket") else ""
        for stage in stages:
            if not isinstance(stage, Mapping) or not isinstance(stage.get("StageName"), str):
                limits.append(Limit(region, API, "malformed"))
                continue
            found = _destination(stage.get("Destination"))
            out.append(
                Source(
                    "api",
                    region,
                    f"{api_id}/{stage['StageName']}",
                    _access_state(stage.get("AccessLogEnabled"), NO_ACCESS),
                    kind,
                    (found,) if found else (),
                    found is None
                    and _may_log(_access_state(stage.get("AccessLogEnabled"), NO_ACCESS)),
                    _cite(sources, (API,), region),
                )
            )


def _bucket_sources(sources, limits, out):
    listed = set()
    for row in _read(sources, BUCKET_LOGGING, GLOBAL, limits):
        name = row.get("Bucket")
        if not isinstance(name, str) or not name:
            limits.append(Limit(GLOBAL, BUCKET_LOGGING, "malformed"))
            continue
        listed.add(name)
        state = _on_off(row.get("LoggingEnabled"))
        target = row.get("TargetInAccount")
        found = (Destination("s3", _position(target)),) if state == ON else ()
        out.append(
            Source(
                "buckets",
                GLOBAL,
                name,
                state,
                "",
                found,
                state == UNKNOWN,
                _cite(sources, (BUCKET_LOGGING,), GLOBAL),
            )
        )
    for row in _read(sources, INVENTORY_BUCKETS, GLOBAL, limits):
        name = row.get("Name")
        if isinstance(name, str) and name and name not in listed:
            out.append(
                Source(
                    "buckets",
                    GLOBAL,
                    name,
                    UNKNOWN,
                    "not_in_read",
                    (),
                    True,
                    _cite(sources, (INVENTORY_BUCKETS, BUCKET_LOGGING), GLOBAL),
                )
            )


def _function_sources(sources, region, limits, out):
    for row in _read(sources, FUNCTIONS, region, limits):
        name = row.get("FunctionName")
        if not isinstance(name, str) or not name:
            limits.append(Limit(region, FUNCTIONS, "malformed"))
            continue
        fmt = row.get("LogFormat") if row.get("LogFormat") in ("Text", "JSON") else ""
        group = {True: "default_group", False: "custom_group"}.get(row.get("DefaultLogGroup"), "")
        out.append(
            Source(
                "functions",
                region,
                name,
                CONFIGURED,
                " · ".join(part for part in (fmt, group) if part),
                (Destination("logs", "own"),),
                False,
                _cite(sources, (FUNCTIONS,), region),
            )
        )


def log_source_review(regions: Iterable[str], sources: Mapping) -> Review:
    """Items 9.5 and 9.11 from the saved sources; every gap is a limit, never a clean result."""
    regions = tuple(sorted(regions))
    limits: list[Limit] = []
    found: list[Source] = []
    for region in regions:
        _flow_sources(sources, region, limits, found)
        _lb_sources(sources, region, limits, found)
        _waf_sources(sources, region, region, WAF_ACLS, WAF, limits, found)
        _api_sources(sources, region, limits, found)
        _function_sources(sources, region, limits, found)
    _cloudfront_sources(sources, limits, found)
    _waf_sources(sources, GLOBAL, GLOBAL, CLOUDFRONT_ACLS, CLOUDFRONT_WAF, limits, found)
    _bucket_sources(sources, limits, found)
    trails = trail_log.trail_review(regions, sources)
    limits.extend(Limit(region, key, status) for key, region, status in trails.gaps)
    ordered = tuple(sorted(found, key=lambda s: (s.family, s.region, s.identity)))
    return Review(regions, ordered, tuple(dict.fromkeys(limits)), trails)


def family_counts(review: Review) -> dict[str, Counter]:
    counts: dict[str, Counter] = {family: Counter() for family in FAMILIES}
    for source in review.sources:
        counts[source.family][source.state] += 1
    return counts


def destination_counts(review: Review) -> Counter:
    """Destinations by (service, position); trail buckets are S3 with their own position."""
    counts: Counter = Counter()
    for source in review.sources:
        for found in source.destinations:
            counts[found.service, found.position] += 1
        if source.destination_unknown:
            counts["unknown", "unknown"] += 1
    for trail in review.trails.trails:
        if trail.destination in ("own", "outside"):
            counts["s3", trail.destination] += 1
    return counts


__all__ = [
    "FAMILIES",
    "ITEM_CENTRAL",
    "ITEM_SOURCES",
    "ITEMS",
    "Destination",
    "Limit",
    "Review",
    "Source",
    "destination_counts",
    "family_counts",
    "log_source_review",
]
