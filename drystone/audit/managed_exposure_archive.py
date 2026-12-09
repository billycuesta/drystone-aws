"""Allowlist only RDS and EKS configuration needed for exposure analysis."""

from collections.abc import Mapping

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

COLLECTOR = "managed_exposure"
RDS = "rds/instance_exposure"
EKS = "eks/endpoint_access"
INSTANCES = "DescribeDBInstances"
LIST_CLUSTERS = "ListClusters"
DESCRIBE_CLUSTER = "DescribeCluster"

_DB = {
    "DBInstanceIdentifier": str,
    "DBInstanceArn": str,
    "Engine": str,
    "PubliclyAccessible": bool,
    "Endpoint": {"Port": int},
    "DBSubnetGroup": {"VpcId": str, "Subnets": [{"SubnetIdentifier": str}]},
    "VpcSecurityGroups": [{"VpcSecurityGroupId": str}],
}
_CLUSTER = {
    "name": str,
    "resourcesVpcConfig": {
        "endpointPublicAccess": bool,
        "endpointPrivateAccess": bool,
        "publicAccessCidrs": [str],
        "vpcId": str,
        "subnetIds": [str],
        "securityGroupIds": [str],
        "clusterSecurityGroupId": str,
    },
}
_SHAPES = {
    ("rds", INSTANCES): ("DBInstances", [_DB]),
    ("eks", LIST_CLUSTERS): ("clusters", [str]),
    ("eks", DESCRIBE_CLUSTER): ("cluster", _CLUSTER),
}
OPERATIONS = frozenset(_SHAPES)


def _project(value, shape):
    if isinstance(shape, dict) and isinstance(value, Mapping):
        return {key: _project(value[key], kind) for key, kind in shape.items() if key in value}
    if isinstance(shape, list) and isinstance(value, (list, tuple)):
        return [_project(item, shape[0]) for item in value]
    if type(value) is shape:
        return value
    raise MalformedNetworkListing


def project_read(service, operation, response, *, name=None):
    member, shape = _SHAPES[service, operation]
    if not isinstance(response, Mapping) or "Error" in response or member not in response:
        raise MalformedNetworkListing
    result = _project(response[member], shape)
    if operation == INSTANCES and any(not db.get("DBInstanceIdentifier") for db in result):
        raise MalformedNetworkListing
    if operation == LIST_CLUSTERS and any(not cluster for cluster in result):
        raise MalformedNetworkListing
    if operation == DESCRIBE_CLUSTER and (
        not name or result.get("name") != name or "resourcesVpcConfig" not in result
    ):
        raise MalformedNetworkListing
    return member, result


def project_archive(service, operation, *, params, response, error, http_status):
    name = (params or {}).get("name") if operation == DESCRIBE_CLUSTER else None
    params = {"name": name} if isinstance(name, str) else {}
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": aws_error_code(code)}, "error"
    try:
        member, projected = project_read(service, operation, response, name=name)
    except MalformedNetworkListing:
        return params, None, None, "partial"
    return params, {member: projected}, None, "success"
