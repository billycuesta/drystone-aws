"""Allowlist the AWS Query pages used by the load balancer collector."""

from collections.abc import Mapping

from drystone.audit.network_path_archive import MalformedNetworkListing, _project, aws_error_code


def _fields(*names):
    return dict.fromkeys(names)


_ACTION = _fields("Type", "TargetGroupArn") | {
    "ForwardConfig": {"TargetGroups": [_fields("TargetGroupArn", "Weight")]},
}
_OPERATIONS = {
    ("elbv2", "DescribeLoadBalancers"): (
        "LoadBalancers",
        ("LoadBalancerArn",),
        _fields("LoadBalancerArn", "Type", "Scheme", "VpcId", "DNSName", "IpAddressType")
        | {
            "AvailabilityZones": [_fields("SubnetId", "ZoneName")],
            "SecurityGroups": [None],
            "State": _fields("Code"),
        },
    ),
    ("elbv2", "DescribeListeners"): (
        "Listeners",
        ("ListenerArn",),
        _fields("ListenerArn", "Port", "Protocol", "SslPolicy")
        | {"Certificates": [_fields("CertificateArn")], "DefaultActions": [_ACTION]},
    ),
    ("elbv2", "DescribeListenerCertificates"): (
        "Certificates",
        ("CertificateArn",),
        _fields("CertificateArn"),
    ),
    ("elbv2", "DescribeRules"): (
        "Rules",
        ("RuleArn",),
        _fields("RuleArn") | {"Actions": [_ACTION]},
    ),
    ("elbv2", "DescribeTargetGroups"): (
        "TargetGroups",
        ("TargetGroupArn",),
        _fields("TargetGroupArn", "Protocol", "Port", "TargetType", "VpcId"),
    ),
    ("elbv2", "DescribeTargetHealth"): (
        "TargetHealthDescriptions",
        ("Target", "Id"),
        {"Target": _fields("Id", "Port", "AvailabilityZone")},
    ),
    ("elbv2", "DescribeSSLPolicies"): (
        "SslPolicies",
        ("Name",),
        _fields("Name") | {"SslProtocols": [None], "Ciphers": [_fields("Name")]},
    ),
    ("elb", "DescribeLoadBalancers"): (
        "LoadBalancerDescriptions",
        ("LoadBalancerName",),
        _fields("LoadBalancerName", "Scheme", "VPCId", "DNSName")
        | {
            "Subnets": [None],
            "SecurityGroups": [None],
            "Instances": [_fields("InstanceId")],
            "ListenerDescriptions": [
                {
                    "Listener": _fields(
                        "LoadBalancerPort",
                        "Protocol",
                        "InstancePort",
                        "InstanceProtocol",
                        "SSLCertificateId",
                    ),
                    "PolicyNames": [None],
                }
            ],
        },
    ),
    ("elb", "DescribeLoadBalancerPolicies"): (
        "PolicyDescriptions",
        ("PolicyName",),
        _fields("PolicyName", "PolicyTypeName")
        | {"PolicyAttributeDescriptions": [_fields("AttributeName", "AttributeValue")]},
    ),
}
OPERATIONS = frozenset(_OPERATIONS)
_REQUEST_FIELDS = {
    "DescribeListeners": {"LoadBalancerArn": None},
    "DescribeRules": {"ListenerArn": None},
    "DescribeListenerCertificates": {"ListenerArn": None},
    "DescribeTargetGroups": {"LoadBalancerArn": None},
    "DescribeTargetHealth": {"TargetGroupArn": None},
    "DescribeSSLPolicies": {"Names": [None], "LoadBalancerType": None},
    "DescribeLoadBalancerPolicies": {"LoadBalancerName": None, "PolicyNames": [None]},
}


def project_page(service, operation, page):
    member, identity, shape = _OPERATIONS[service, operation]
    if not isinstance(page, Mapping) or "Error" in page or member not in page:
        raise MalformedNetworkListing
    result = _project(page, {member: [shape], "NextMarker": None})
    for row in result[member]:
        identifier = row
        for key in identity:
            identifier = identifier.get(key) if isinstance(identifier, Mapping) else None
        if not isinstance(identifier, str) or not identifier:
            raise MalformedNetworkListing
    if "NextMarker" in result and not isinstance(result["NextMarker"], str):
        raise MalformedNetworkListing
    if operation == "DescribeLoadBalancerPolicies":
        for row in result[member]:
            attrs = row.pop("PolicyAttributeDescriptions", None)
            if row.get("PolicyTypeName") == "SSLNegotiationPolicyType" and attrs is not None:
                row["PolicyAttributeDescriptions"] = [
                    attr
                    for attr in attrs
                    if attr.get("AttributeValue") in ("true", "false")
                    or (
                        attr.get("AttributeName") == "Reference-Security-Policy"
                        and isinstance(attr.get("AttributeValue"), str)
                        and attr["AttributeValue"].startswith("ELBSample-")
                    )
                ]
    return member, result


def project_archive(service, operation, *, params, response, error, http_status):
    try:
        request = _project(
            params or {}, _fields("Marker", "PageSize") | _REQUEST_FIELDS.get(operation, {})
        )
    except MalformedNetworkListing:
        request = {}
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return request, None, {"code": aws_error_code(code)}, "error"
    try:
        _, projected = project_page(service, operation, response)
    except MalformedNetworkListing:
        return request, None, None, "partial"
    return request, projected, None, "success"
