"""Keep only configuration needed to describe external network connections."""

from collections.abc import Mapping

from drystone.audit.network_path_archive import MalformedNetworkListing, _project, aws_error_code


def _fields(*names):
    return dict.fromkeys(names)


# Operation -> response member, identifying field(s), row projection.
_LISTS = {
    "DescribeConnections": (
        "connections",
        ("connectionId",),
        _fields("connectionId", "connectionState", "ownerAccount"),
    ),
    "DescribeVirtualInterfaces": (
        "virtualInterfaces",
        ("virtualInterfaceId",),
        _fields(
            "virtualInterfaceId",
            "virtualInterfaceState",
            "virtualInterfaceType",
            "ownerAccount",
            "connectionId",
            "virtualGatewayId",
            "directConnectGatewayId",
            "region",
            "asn",
            "asnLong",
            "customerAddress",
        )
        | {"routeFilterPrefixes": [{"cidr": None}]},
    ),
    "DescribeDirectConnectGateways": (
        "directConnectGateways",
        ("directConnectGatewayId",),
        _fields("directConnectGatewayId", "directConnectGatewayState", "ownerAccount"),
    ),
    "DescribeDirectConnectGatewayAssociations": (
        "directConnectGatewayAssociations",
        ("associationId",),
        _fields(
            "associationId",
            "associationState",
            "virtualGatewayId",
            "virtualGatewayRegion",
            "virtualGatewayOwnerAccount",
        )
        | {
            "associatedGateway": _fields("id", "type", "ownerAccount", "region"),
            "associatedCoreNetwork": _fields("id", "ownerAccount"),
            "allowedPrefixesToDirectConnectGateway": [{"cidr": None}],
        },
    ),
    "DescribeDirectConnectGatewayAttachments": (
        "directConnectGatewayAttachments",
        ("virtualInterfaceId",),
        _fields(
            "virtualInterfaceId",
            "virtualInterfaceRegion",
            "virtualInterfaceOwnerAccount",
            "attachmentState",
            "attachmentType",
        ),
    ),
    "DescribeTransitGatewayAttachments": (
        "TransitGatewayAttachments",
        ("TransitGatewayAttachmentId",),
        _fields(
            "TransitGatewayAttachmentId",
            "TransitGatewayId",
            "TransitGatewayOwnerId",
            "ResourceId",
            "ResourceType",
            "ResourceOwnerId",
            "State",
        )
        | {"Association": _fields("TransitGatewayRouteTableId", "State")},
    ),
    "DescribeTransitGatewayRouteTables": (
        "TransitGatewayRouteTables",
        ("TransitGatewayRouteTableId",),
        _fields("TransitGatewayRouteTableId", "TransitGatewayId", "State"),
    ),
    "SearchTransitGatewayRoutes": (
        "Routes",
        ("DestinationCidrBlock", "PrefixListId"),
        _fields(
            "DestinationCidrBlock",
            "PrefixListId",
            "State",
            "Type",
            "TransitGatewayRouteTableAnnouncementId",
        )
        | {
            "TransitGatewayAttachments": [
                _fields("TransitGatewayAttachmentId", "ResourceId", "ResourceType")
            ]
        },
    ),
    "DescribeVpcEndpointServiceConfigurations": (
        "ServiceConfigurations",
        ("ServiceId",),
        _fields("ServiceId", "ServiceState", "AcceptanceRequired")
        | {"NetworkLoadBalancerArns": [None], "GatewayLoadBalancerArns": [None]},
    ),
    "DescribeVpcEndpointServicePermissions": (
        "AllowedPrincipals",
        ("Principal",),
        _fields("Principal", "PrincipalType"),
    ),
    "DescribeLoadBalancers": (
        "LoadBalancers",
        ("LoadBalancerArn",),
        _fields("LoadBalancerArn", "VpcId"),
    ),
}
DX_OPERATIONS = frozenset(name for name, (member, *_rest) in _LISTS.items() if member[0].islower())
EC2_OPERATIONS = frozenset(_LISTS) - DX_OPERATIONS - {"DescribeLoadBalancers"}
ROUTE_SEARCH = "SearchTransitGatewayRoutes"


def project_page(operation, page, *, region=None):
    member, identity, fields = _LISTS[operation]
    if not isinstance(page, Mapping) or "Error" in page or member not in page:
        raise MalformedNetworkListing
    token = "nextToken" if operation in DX_OPERATIONS else "NextToken"
    if operation == "DescribeLoadBalancers":
        token = "NextMarker"
    schema = {member: [fields], token: None}
    if operation == ROUTE_SEARCH:
        schema["AdditionalRoutesAvailable"] = None
    result = _project(page, schema)
    if any(
        not any(isinstance(row.get(key), str) and row[key] for key in identity)
        for row in result[member]
    ):
        raise MalformedNetworkListing
    if token in result and not isinstance(result[token], str):
        raise MalformedNetworkListing
    if (
        "AdditionalRoutesAvailable" in result
        and type(result["AdditionalRoutesAvailable"]) is not bool
    ):
        raise MalformedNetworkListing
    if operation == "DescribeVirtualInterfaces" and region is not None:
        # The API can return VIFs from other regions. Keep only the regional slice.
        result[member] = [row for row in result[member] if row.get("region") in (None, region)]
    return member, result


def project_archive(operation, *, region, params, response, error, http_status):
    fields = {
        "DescribeDirectConnectGatewayAssociations": {"directConnectGatewayId": str},
        "DescribeDirectConnectGatewayAttachments": {"directConnectGatewayId": str},
        "DescribeVpcEndpointServicePermissions": {"ServiceId": str},
        ROUTE_SEARCH: {"TransitGatewayRouteTableId": str, "MaxResults": int},
        "DescribeLoadBalancers": {"Marker": str, "PageSize": int},
    }.get(operation, {})
    if operation != "DescribeLoadBalancers":
        fields = fields | ({"nextToken": str} if operation in DX_OPERATIONS else {"NextToken": str})
    request = {
        key: params[key] for key, kind in fields.items() if params and type(params.get(key)) is kind
    }
    if (
        operation == ROUTE_SEARCH
        and params
        and params.get("Filters") == [{"Name": "type", "Values": ["static", "propagated"]}]
    ):
        request["Filters"] = params["Filters"]
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return request, None, {"code": aws_error_code(code)}, "error"
    try:
        _, projected = project_page(operation, response, region=region)
    except MalformedNetworkListing:
        return request, None, None, "partial"
    status = "success"
    if (
        operation == ROUTE_SEARCH
        and not projected.get("NextToken")
        and projected.get("AdditionalRoutesAvailable") is not False
    ):
        status = "partial"
    return request, projected, None, status
