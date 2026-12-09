"""Read regional load balancer configuration, without opening connections."""

from drystone.audit.load_balancer_archive import project_page
from drystone.collect.aws.network_connections import child, entry
from drystone.collect.base import Collector

V2 = "elbv2/load_balancers"
CLASSIC = "elb/load_balancers"


def _rows(service, api, pages):
    rows = []
    for page in pages:
        member, projected = project_page(service, api, page)
        rows.extend(projected[member])
    return rows


def _attach(parent, field, read, api, **params):
    child(parent, field, lambda: (read(api, **params), "collected"))


def _v2(read):
    rows = read("DescribeLoadBalancers")
    policies = {}
    for lb in rows:
        by_lb = {"LoadBalancerArn": lb["LoadBalancerArn"]}
        _attach(lb, "Listeners", read, "DescribeListeners", **by_lb)
        _attach(lb, "TargetGroups", read, "DescribeTargetGroups", **by_lb)
        for listener in lb.get("Listeners", ()):
            selector = {"ListenerArn": listener["ListenerArn"]}
            if lb.get("Type") == "application":
                _attach(listener, "Rules", read, "DescribeRules", **selector)
            if listener.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            _attach(
                listener, "ListenerCertificates", read, "DescribeListenerCertificates", **selector
            )
            if name := listener.get("SslPolicy"):
                kind = lb.get("Type")
                if (name, kind) not in policies:
                    policy = {}
                    _attach(
                        policy,
                        "Policy",
                        read,
                        "DescribeSSLPolicies",
                        Names=[name],
                        **(
                            {"LoadBalancerType": kind} if kind in ("application", "network") else {}
                        ),
                    )
                    policies[name, kind] = policy
                listener.update(policies[name, kind])
        for group in lb.get("TargetGroups", ()):
            _attach(
                group,
                "Targets",
                read,
                "DescribeTargetHealth",
                TargetGroupArn=group["TargetGroupArn"],
            )
    return rows


def _classic(read):
    rows = read("DescribeLoadBalancers")
    samples = {}
    for lb in rows:
        names = sorted(
            {
                name
                for row in lb.get("ListenerDescriptions", ())
                if row.get("Listener", {}).get("Protocol") in ("HTTPS", "SSL")
                for name in row.get("PolicyNames", ())
            }
        )
        if not names:
            continue
        _attach(
            lb,
            "Policies",
            read,
            "DescribeLoadBalancerPolicies",
            LoadBalancerName=lb["LoadBalancerName"],
            PolicyNames=names,
        )
        for policy in lb.get("Policies", ()):
            for attr in policy.get("PolicyAttributeDescriptions", ()):
                if attr.get("AttributeName") != "Reference-Security-Policy" or not attr.get(
                    "AttributeValue"
                ):
                    continue
                reference = attr["AttributeValue"]
                if reference not in samples:
                    sample = {}
                    _attach(
                        sample,
                        "Reference",
                        read,
                        "DescribeLoadBalancerPolicies",
                        PolicyNames=[reference],
                    )
                    samples[reference] = sample
                policy.update(samples[reference])
    return rows


class LoadBalancersCollector(Collector):
    service = "load_balancers"
    produces = {
        V2: tuple(
            f"elasticloadbalancing:{api}"
            for api in (
                "DescribeLoadBalancers",
                "DescribeListeners",
                "DescribeRules",
                "DescribeTargetGroups",
                "DescribeTargetHealth",
                "DescribeSSLPolicies",
                "DescribeListenerCertificates",
            )
        ),
        CLASSIC: (
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeLoadBalancerPolicies",
        ),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            for key, client_service, collect in ((V2, "elbv2", _v2), (CLASSIC, "elb", _classic)):
                yield entry(
                    ctx,
                    region,
                    key,
                    self.produces[key],
                    self._read,
                    ctx,
                    region,
                    client_service,
                    collect,
                )

    @staticmethod
    def _read(ctx, region, service, collect):
        client = ctx.client(service, region)
        calls = {
            "DescribeLoadBalancers": lambda **kw: client.get_paginator(
                "describe_load_balancers"
            ).paginate(**kw)
        }
        if service == "elb":
            calls["DescribeLoadBalancerPolicies"] = lambda **kw: (
                client.describe_load_balancer_policies(**kw),
            )
        else:
            calls.update(
                {
                    "DescribeListeners": lambda **kw: client.get_paginator(
                        "describe_listeners"
                    ).paginate(**kw),
                    "DescribeRules": lambda **kw: client.get_paginator("describe_rules").paginate(
                        **kw
                    ),
                    "DescribeTargetGroups": lambda **kw: client.get_paginator(
                        "describe_target_groups"
                    ).paginate(**kw),
                    "DescribeSSLPolicies": lambda **kw: client.get_paginator(
                        "describe_ssl_policies"
                    ).paginate(**kw),
                    "DescribeListenerCertificates": lambda **kw: client.get_paginator(
                        "describe_listener_certificates"
                    ).paginate(**kw),
                    "DescribeTargetHealth": lambda **kw: (client.describe_target_health(**kw),),
                }
            )
        return collect(lambda api, **params: _rows(service, api, calls[api](**params)))
