"""Allowlist the AWS reads used to calculate saved network paths."""

from collections.abc import Mapping

from drystone.audit.data_access_archive import aws_error_code

_OPERATIONS = {
    ("ec2", "DescribeSecurityGroupRules"): (
        "SecurityGroupRules",
        "SecurityGroupRuleId",
        "NextToken",
        dict.fromkeys(
            (
                "SecurityGroupRuleId",
                "GroupId",
                "GroupOwnerId",
                "IsEgress",
                "IpProtocol",
                "FromPort",
                "ToPort",
                "CidrIpv4",
                "CidrIpv6",
                "PrefixListId",
                "Description",
            )
        )
        | {
            "ReferencedGroupInfo": dict.fromkeys(
                ("GroupId", "UserId", "VpcId", "VpcPeeringConnectionId")
            )
        },
    ),
    ("ec2", "DescribeNetworkAcls"): (
        "NetworkAcls",
        "NetworkAclId",
        "NextToken",
        dict.fromkeys(("NetworkAclId", "VpcId", "OwnerId", "IsDefault"))
        | {
            "Associations": [dict.fromkeys(("NetworkAclAssociationId", "SubnetId"))],
            "Entries": [
                dict.fromkeys(
                    ("RuleNumber", "Protocol", "RuleAction", "Egress", "CidrBlock", "Ipv6CidrBlock")
                )
                | {
                    "PortRange": dict.fromkeys(("From", "To")),
                    "IcmpTypeCode": dict.fromkeys(("Type", "Code")),
                }
            ],
        },
    ),
    ("ec2", "DescribeNetworkInterfaces"): (
        "NetworkInterfaces",
        "NetworkInterfaceId",
        "NextToken",
        dict.fromkeys(
            (
                "NetworkInterfaceId",
                "VpcId",
                "SubnetId",
                "OwnerId",
                "InterfaceType",
                "Status",
                "PrivateIpAddress",
                "Ipv6Address",
                "RequesterId",
                "RequesterManaged",
                "Description",
            )
        )
        | {
            "Attachment": dict.fromkeys(
                ("AttachmentId", "InstanceId", "InstanceOwnerId", "Status")
            ),
            "Operator": dict.fromkeys(("Managed", "Principal")),
            "Association": dict.fromkeys(("PublicIp", "CarrierIp", "CustomerOwnedIp")),
            "PrivateIpAddresses": [
                {
                    "PrivateIpAddress": None,
                    "Primary": None,
                    "Association": dict.fromkeys(("PublicIp", "CarrierIp", "CustomerOwnedIp")),
                }
            ],
            "Ipv6Addresses": [dict.fromkeys(("Ipv6Address", "IsPrimaryIpv6"))],
            "Groups": [{"GroupId": None}],
        },
    ),
    ("ec2", "DescribeManagedPrefixLists"): (
        "PrefixLists",
        "PrefixListId",
        "NextToken",
        dict.fromkeys(("PrefixListId", "PrefixListName", "OwnerId", "AddressFamily")),
    ),
    ("ec2", "GetManagedPrefixListEntries"): (
        "Entries",
        "Cidr",
        "NextToken",
        {"Cidr": None},
    ),
    ("lambda", "ListFunctions"): (
        "Functions",
        "FunctionName",
        "NextMarker",
        {
            "FunctionName": None,
            "FunctionArn": None,
            "VpcConfig": dict.fromkeys(
                ("VpcId", "SubnetIds", "SecurityGroupIds", "Ipv6AllowedForDualStack")
            )
            | {"SubnetIds": [None], "SecurityGroupIds": [None]},
        },
    ),
}
OPERATIONS = frozenset(_OPERATIONS)


class MalformedNetworkListing(ValueError):
    """An AWS page could not establish a readable listing."""


def _project(value, fields):
    if isinstance(fields, dict):
        if not isinstance(value, Mapping):
            raise MalformedNetworkListing
        return {key: _project(value[key], shape) for key, shape in fields.items() if key in value}
    if isinstance(fields, list):
        if not isinstance(value, (list, tuple)):
            raise MalformedNetworkListing
        return [_project(item, fields[0]) for item in value]
    if type(value) not in (str, int, bool):
        raise MalformedNetworkListing
    return value


def project_page(service, operation, page):
    member, identity, token, fields = _OPERATIONS[service, operation]
    if not isinstance(page, Mapping) or "Error" in page or member not in page:
        raise MalformedNetworkListing
    result = _project(page, {member: [fields], token: None})
    if any(not isinstance(row.get(identity), str) or not row[identity] for row in result[member]):
        raise MalformedNetworkListing
    if token in result and not isinstance(result[token], str):
        raise MalformedNetworkListing
    return member, result


def project_archive(service, operation, *, params, response, error, http_status):
    token = "Marker" if service == "lambda" else "NextToken"
    fields = ((token, str), ("MaxResults", int), ("IncludeManagedResources", bool))
    if operation == "GetManagedPrefixListEntries":
        fields = ((token, str), ("MaxResults", int), ("PrefixListId", str))
    elif operation == "DescribeManagedPrefixLists":
        fields = ((token, str), ("MaxResults", int))
    params = {key: params[key] for key, kind in fields if params and type(params.get(key)) is kind}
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
