"""Correlate saved edge configuration without DNS lookups, probing or WAF rule inference."""

import re
from collections import Counter, defaultdict
from collections.abc import Mapping

from drystone.audit.edge_archive import CF, DOMAINS, DOMAINS_V2, EDGE_WAF, REST, V2, WAF
from drystone.facts import load_balancer_exposure as balancers
from drystone.facts.api_exposure import listing
from drystone.facts.network_paths import ports
from drystone.facts.network_paths.endpoints import (
    GROUPS,
    PREFIX_LISTS,
    Evidence,
    arn_parts,
    records,
    text,
)
from drystone.facts.network_paths.layers import protocol_number
from drystone.facts.network_paths.prefix_lists import service_name
from drystone.facts.network_paths.routing import network
from drystone.facts.segmentation_services import observation

FACT = "drystone.facts.edge_protection:edge_and_protection"
GLOBAL_KEYS = (CF, EDGE_WAF)
TLS_REGIONAL_KEYS = (DOMAINS, DOMAINS_V2)
SOURCE_KEYS = (*GLOBAL_KEYS, WAF, balancers.V2, GROUPS, PREFIX_LISTS, REST, V2)
_CF_LIST = "com.amazonaws.global.cloudfront.origin-facing"
_CF_OBSOLETE = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}
_API_OBSOLETE = {"TLS_1_0"}


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def _strings(values):
    return (
        tuple(sorted({v for v in values if text(v)})) if isinstance(values, (list, tuple)) else ()
    )


def _host(value):
    return text(value).lower().rstrip(".")


def _lb_host(value):
    return _host(value).removeprefix("dualstack.")


def _order(rows, key):
    return sorted(rows or (), key=lambda row: text(row.get(key)))


def _distribution_rows(view):
    return _order(listing(view, "global", CF), "Id")


def _coverage(view, key, region):
    return observation(
        "coverage", region, "", ((key, region),) if (key, region) in view else (), unknown=(key,)
    )


def cloudfront_entry_points(view):
    for row in _distribution_rows(view):
        if row.get("Enabled") is True:
            yield observation(
                "cloudfront_entry_point",
                "global",
                "",
                ((CF, "global"),),
                resource=text(row.get("Id")),
                dns=text(row.get("DomainName")),
                aliases=_strings(row.get("Aliases")),
                public=True,
                exposure="apparent",
                resource_kind="edge",
                admin_ports=(),
                data_ports=(),
            )


def _tls_status(policy, obsolete, modern):
    return "obsolete" if policy in obsolete else "modern" if modern else "unknown"


def _tls(kind, key, region, resource, policy, obsolete, modern, **metadata):
    return observation(
        kind,
        region,
        "",
        ((key, region),),
        resource=resource,
        policy=policy,
        obsolete=(policy,) if policy in obsolete else (),
        status=_tls_status(policy, obsolete, modern),
        **metadata,
    )


def _viewer_leg(row):
    default = _get(row.get("DefaultCacheBehavior"), "ViewerProtocolPolicy")
    ordered = row.get("CacheBehaviors")
    if not isinstance(ordered, (list, tuple)) or not isinstance(default, str):
        return (), "not_checked"
    policies = (default, *(_get(behavior, "ViewerProtocolPolicy") for behavior in ordered))
    if any(policy not in ("allow-all", "redirect-to-https", "https-only") for policy in policies):
        return (), "not_checked"
    return policies, "not_encrypted" if "allow-all" in policies else "encrypted"


def cloudfront_tls_rows(view):
    for row in _distribution_rows(view):
        if row.get("Enabled") is not True:
            continue
        cert = row.get("ViewerCertificate")
        viewer_policies, viewer_leg = _viewer_leg(row)
        policy = text(_get(cert, "MinimumProtocolVersion"))
        yield _tls(
            "cloudfront_tls",
            CF,
            "global",
            text(row.get("Id")),
            policy,
            _CF_OBSOLETE,
            re.fullmatch(r"TLSv1\.[23]_20(?:1[89]|[2-9][0-9])", policy) is not None,
            dns=text(row.get("DomainName")),
            viewer_policies=viewer_policies,
            viewer_leg=viewer_leg,
            ssl_support=text(_get(cert, "SSLSupportMethod")),
            certificates=_strings((_get(cert, "ACMCertificateArn"),)),
            default_certificate=(
                _get(cert, "CloudFrontDefaultCertificate") is True
                and not _get(cert, "ACMCertificateArn")
                and not _get(cert, "IAMCertificateId")
            ),
        )


def api_domain_tls_rows(view, region):
    for row in _order(listing(view, region, DOMAINS), "domainName"):
        policy = text(row.get("securityPolicy"))
        yield _tls(
            "api_domain_tls",
            DOMAINS,
            region,
            text(row.get("domainName")),
            policy,
            _API_OBSOLETE,
            policy == "TLS_1_2",
            api="rest",
            endpoints=_strings(_get(row.get("endpointConfiguration"), "types")),
            certificates=_strings((row.get("certificateArn"), row.get("regionalCertificateArn"))),
        )
    for row in _order(listing(view, region, DOMAINS_V2), "DomainName"):
        configs = records(row.get("DomainNameConfigurations")) or ({},)
        for config in sorted(
            configs,
            key=lambda x: tuple(
                text(x.get(k)) for k in ("EndpointType", "SecurityPolicy", "CertificateArn")
            ),
        ):
            policy = text(config.get("SecurityPolicy"))
            yield _tls(
                "api_domain_tls",
                DOMAINS_V2,
                region,
                text(row.get("DomainName")),
                policy,
                _API_OBSOLETE,
                policy == "TLS_1_2",
                api="v2",
                endpoints=_strings((config.get("EndpointType"),)),
                certificates=_strings((config.get("CertificateArn"),)),
            )


def _origin_rule(rule, evidence, region, listener_ports):
    protocol = protocol_number(rule.get("IpProtocol"))
    if protocol is None:
        return "unknown"
    if protocol not in (-1, 6):  # ALB listeners use TCP (HTTP or HTTPS), not UDP or ICMP.
        return "irrelevant"
    if rule.get("IsEgress") is not False:
        return "irrelevant" if rule.get("IsEgress") is True else "unknown"
    if protocol == 6:
        bounds = ports.bounds(rule.get("FromPort"), rule.get("ToPort"))
        if not bounds:
            return "unknown"
        ((lo, hi),) = bounds
        if not any(lo <= port <= hi for port in listener_ports):
            return "irrelevant"
    if any(network(rule.get(key)) is not None for key in ("CidrIpv4", "CidrIpv6")):
        return "bypassable"
    if text(_get(rule.get("ReferencedGroupInfo"), "GroupId")):
        return "bypassable"
    if not (prefix := text(rule.get("PrefixListId"))):
        return "unknown"
    saved = evidence.prefix_list(region, prefix)
    owner, name = text(_get(saved, "OwnerId")), text(_get(saved, "PrefixListName"))
    if not owner or not name:
        return "unknown"
    # Use the network path engine's AWS service label, and never trust a customer list's name.
    if (
        owner == "AWS"
        and name == _CF_LIST
        and service_name(name) == ("global", "cloudfront.origin-facing")
    ):
        return "restricted" if saved.get("AddressFamily") in (None, "IPv4", "IPv6") else "unknown"
    return "bypassable"


def _alb_origin(row, evidence, region):
    refs = {(balancers.V2, region)}
    groups = _strings(row.get("SecurityGroups"))
    listeners = records(row.get("Listeners")) if row.get("ListenersStatus") == "collected" else None
    if listeners is None:
        return "unknown", refs
    listener_ports = {
        listener.get("Port")
        for listener in listeners
        if type(listener.get("Port")) is int and 1 <= listener["Port"] <= 65535
    }
    gap = any(
        type(listener.get("Port")) is not int or listener.get("Port") not in listener_ports
        for listener in listeners
    )
    if not listener_ports:
        return ("unknown" if gap else "restricted"), refs
    refs.add((GROUPS, region))
    rules = evidence.rows(GROUPS, region)
    if not groups or rules is None:
        return "unknown", refs
    gap |= any(not text(rule.get("GroupId")) for rule in rules)
    bypasses, prefix_used = [], False
    for rule in rules:
        if rule.get("GroupId") not in groups:
            continue
        outcome = _origin_rule(rule, evidence, region, listener_ports)
        prefix = bool(text(rule.get("PrefixListId")))
        prefix_used |= outcome != "irrelevant" and prefix
        if outcome == "bypassable":
            bypasses.append(prefix)
        gap |= outcome == "unknown"
    if bypasses:
        # Cite only evidence necessary to prove a bypass. An unrelated gap doesn't erase it.
        if all(bypasses):
            refs.add((PREFIX_LISTS, region))
        return "bypassable", refs
    if prefix_used:
        refs.add((PREFIX_LISTS, region))
    return ("unknown" if gap else "restricted"), refs


def _enabled_references(distributions):
    by_host = defaultdict(set)
    for row in distributions:
        if row.get("Enabled") is not True:
            continue
        for origin in records(row.get("Origins")) or ():
            host = _lb_host(origin.get("DomainName"))
            if host:
                by_host[host].add(text(row.get("Id")))
    return by_host


def _waf_state(acls, field, matches):
    matched, gap = set(), acls is None
    for acl in acls or ():
        resources = acl.get(field) if acl.get(f"{field}Status") == "collected" else None
        if not isinstance(resources, (list, tuple)) or not all(text(arn) for arn in resources):
            gap = True
        elif any(matches(arn) for arn in resources):
            matched.add(text(acl.get("Name")) or text(acl.get("ARN")))
    if matched:
        return "associated", tuple(sorted(matched))
    return ("unknown" if gap else "absent"), ()


def _api_stage_matches(arn, region, resource):
    return arn_parts(arn) == ("apigateway", region, "", resource)


def _api_entries(view, region, acls, by_host, cf_known, coverage):
    for key, identity, stage_name in ((REST, "id", "stageName"), (V2, "ApiId", "StageName")):
        for api in _order(listing(view, region, key), identity):
            ident = text(api.get(identity))
            types = _strings(_get(api.get("endpointConfiguration"), "types"))
            if key == REST and "PRIVATE" in types:
                continue
            stages = records(api.get("Stages")) if api.get("StagesStatus") == "collected" else None
            if stages is None:
                coverage.append(
                    observation(
                        "coverage", region, "", ((key, region),), unknown=(f"{ident} / Stages",)
                    )
                )
                continue
            hosts = (
                f"{ident}.execute-api.{region}.amazonaws.com",
                f"{ident}.execute-api.{region}.amazonaws.com.cn",
            )
            distributions = tuple(
                sorted({distribution for host in hosts for distribution in by_host[host]})
            )
            disabled = (
                api.get("disableExecuteApiEndpoint" if key == REST else "DisableExecuteApiEndpoint")
                is True
            )
            managed_edge = key == REST and "EDGE" in types and not disabled
            for stage in _order(stages, stage_name):
                stage_id = text(stage.get(stage_name))
                refs = [(key, region)]
                if cf_known:
                    refs.append((CF, "global"))
                if key == REST:
                    path = f"/restapis/{ident}/stages/{stage_id}"
                    waf, web_acls = _waf_state(
                        acls,
                        "APIResources",
                        lambda arn, path=path: _api_stage_matches(arn, region, path),
                    )
                    if acls is not None:
                        refs.append((WAF, region))
                else:
                    waf, web_acls = "unsupported", ()
                yield observation(
                    "api_stage_edge",
                    region,
                    "",
                    refs,
                    resource=f"{ident}/{stage_id}",
                    api="rest" if key == REST else text(api.get("ProtocolType")) or "v2",
                    default_disabled=disabled,
                    cloudfront=distributions,
                    cloudfront_status=_cloudfront_status(cf_known, distributions, managed_edge),
                    waf=waf,
                    web_acls=web_acls,
                )


def _cloudfront_status(known, matches, managed=False):
    if managed:
        return "managed"
    if matches:
        return "referenced"
    return "no_match" if known else "unknown"


def _origin_observation(origin, albs, evidence):
    domain = text(origin.get("DomainName"))
    kind = text(origin.get("Type"))
    if kind not in {"s3", "s3_website", "custom", "vpc"}:
        kind = "unknown"
    oac = text(origin.get("OriginAccessControlId"))
    oai = text(origin.get("OriginAccessIdentity"))
    matched = albs.get(_lb_host(domain), ())
    refs = {(CF, "global")}
    resource = ""
    if kind in ("s3", "s3_website"):
        bypass = "restricted" if oac or oai else "bypassable"
    elif kind in {"custom", "vpc"} and len(matched) == 1:
        region, row = matched[0]
        resource = row["LoadBalancerArn"]
        bypass, alb_refs = _alb_origin(row, evidence, region)
        refs.update(alb_refs)
        kind = "alb"
    else:
        bypass = "unknown"
    return dict(
        id=text(origin.get("Id")),
        domain=domain,
        origin_type=kind,
        resource=resource,
        oac=oac,
        oai=oai,
        protocol=text(origin.get("OriginProtocolPolicy")),
        bypass=bypass,
        refs=tuple(sorted(refs)),
    )


def edge_and_protection(view, *, regions=None, region_filter=None):
    scope = sorted(
        set(regions)
        if regions is not None
        else {r for k, r in view if k in SOURCE_KEYS and r != "global"}
    )
    selected = [r for r in scope if region_filter in (None, r)]
    show_global = region_filter in (None, "global")
    rows, coverage = [], []
    distributions = _distribution_rows(view)
    cf_known = listing(view, "global", CF) is not None
    edge_acls = listing(view, "global", EDGE_WAF)
    acls_by_arn = {row.get("ARN"): text(row.get("Name")) for row in edge_acls or ()}
    regional_acls = {r: listing(view, r, WAF) for r in scope}
    by_host = _enabled_references(distributions)
    albs = defaultdict(list)
    network_evidence = Evidence(
        entry
        for (key, r), (entry, _) in view.items()
        if key in (GROUPS, PREFIX_LISTS) and r in scope
    )
    for region in scope if show_global else selected:
        lbs = balancers.listings(view, region, balancers.V2)
        if lbs is None:
            coverage.append(_coverage(view, balancers.V2, region))
        for lb in _order(lbs, "LoadBalancerArn"):
            if lb.get("Type") != "application" or lb.get("Scheme") != "internet-facing":
                continue
            ident = lb["LoadBalancerArn"]
            host = _lb_host(lb.get("DNSName"))
            if host:
                albs[host].append((region, lb))
            if region not in selected:
                continue
            refs = [(balancers.V2, region)]
            if cf_known:
                refs.append((CF, "global"))
            acls = regional_acls[region]
            waf, web_acls = _waf_state(acls, "ALBResources", lambda arn, ident=ident: arn == ident)
            if acls is not None:
                refs.append((WAF, region))
            matches = tuple(sorted(by_host[host]))
            rows.append(
                observation(
                    "alb_edge",
                    region,
                    "",
                    refs,
                    resource=ident,
                    dns=text(lb.get("DNSName")),
                    cloudfront=matches,
                    cloudfront_status=_cloudfront_status(cf_known, matches),
                    waf=waf,
                    web_acls=web_acls,
                )
            )
    if not cf_known and (show_global or selected):
        coverage.append(_coverage(view, CF, "global"))
    if show_global:
        if edge_acls is None:
            coverage.append(_coverage(view, EDGE_WAF, "global"))
        for row in distributions:
            refs = [(CF, "global")]
            acl = row.get("WebACLId")
            name = acls_by_arn.get(acl)
            if name:
                refs.append((EDGE_WAF, "global"))
            origins = tuple(
                _origin_observation(origin, albs, network_evidence)
                for origin in _order(records(row.get("Origins")), "Id")
            )
            rows.append(
                observation(
                    "cloudfront_edge",
                    "global",
                    "",
                    refs,
                    resource=text(row.get("Id")),
                    enabled=row.get("Enabled"),
                    dns=text(row.get("DomainName")),
                    aliases=_strings(row.get("Aliases")),
                    waf="associated" if text(acl) else "absent" if acl == "" else "unknown",
                    web_acls=(name or acl,) if text(acl) else (),
                    web_acl_id=text(acl),
                    origins=origins,
                    policy=text(_get(row.get("ViewerCertificate"), "MinimumProtocolVersion")),
                )
            )
    for region in selected:
        acls = regional_acls[region]
        for key in (WAF, REST, V2):
            if listing(view, region, key) is None:
                coverage.append(_coverage(view, key, region))
        for acl in _order(acls, "ARN"):
            missing = tuple(
                f"{acl.get('ARN')} / {field}"
                for field in ("ALBResources", "APIResources")
                if acl.get(f"{field}Status") != "collected"
            )
            if missing:
                coverage.append(
                    observation("coverage", region, "", ((WAF, region),), unknown=missing)
                )
        rows.extend(_api_entries(view, region, acls, by_host, cf_known, coverage))
    rows.sort(key=lambda row: (row["region"], row["kind"], row["values"]["resource"]))
    counts = Counter(row["kind"] for row in rows)
    counts.update(row["values"]["waf"] for row in rows)
    counts["bypassable"] = sum(
        origin["bypass"] == "bypassable"
        for row in rows
        if row["values"].get("enabled") is True
        for origin in row["values"]["origins"]
    )
    no_controls = (
        ((CF, "global"), (EDGE_WAF, "global"), *((WAF, r) for r in scope))
        if region_filter is None
        and scope
        and cf_known
        and not distributions
        and edge_acls is not None
        and not edge_acls
        and all(regional_acls[r] is not None and not regional_acls[r] for r in scope)
        else ()
    )
    return dict(
        rows=rows,
        counts=dict(counts),
        coverage=coverage,
        no_edge_controls=no_controls,
        not_applicable=None,
    )
