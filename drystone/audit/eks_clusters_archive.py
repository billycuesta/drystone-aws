"""Closed EKS projections for the container review, not endpoint or cluster internals."""

import re
from collections.abc import Mapping

from drystone.audit.network_path_archive import MalformedNetworkListing, aws_error_code

COLLECTOR = "eks_clusters"
KEY = "eks/clusters"
LIST_CLUSTERS = "ListClusters"
DESCRIBE_CLUSTER = "DescribeCluster"
OPERATIONS = frozenset({LIST_CLUSTERS, DESCRIBE_CLUSTER})
LOG_TYPES = ("api", "audit", "authenticator", "controllerManager", "scheduler")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}")
_VERSION = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?")


def cluster_name(value):
    return isinstance(value, str) and bool(_NAME.fullmatch(value))


def cluster_version(value):
    return isinstance(value, str) and bool(_VERSION.fullmatch(value))


def _enabled_types(logging):
    groups = logging.get("clusterLogging") if isinstance(logging, Mapping) else None
    if not isinstance(groups, (list, tuple)):
        return None
    flags = {}
    for group in groups:
        if not isinstance(group, Mapping):
            return None
        enabled, types = group.get("enabled"), group.get("types")
        if type(enabled) is not bool or not isinstance(types, (list, tuple)) or not types:
            return None
        for kind in types:
            if kind not in LOG_TYPES or flags.setdefault(kind, enabled) != enabled:
                return None
    return sorted(kind for kind, enabled in flags.items() if enabled)


def project_read(operation, response, *, name=None):
    if not isinstance(response, Mapping) or "Error" in response:
        raise MalformedNetworkListing
    if operation == LIST_CLUSTERS:
        names = response.get("clusters")
        token = response.get("nextToken")
        if (
            not isinstance(names, (list, tuple))
            or not all(cluster_name(item) for item in names)
            or ("nextToken" in response and (not isinstance(token, str) or not token))
        ):
            raise MalformedNetworkListing
        return "clusters", list(names)
    row = response.get("cluster")
    if not cluster_name(name) or not isinstance(row, Mapping) or row.get("name") != name:
        raise MalformedNetworkListing
    result = {"name": name}
    if cluster_version(version := row.get("version")):
        result["version"] = version
    if (enabled := _enabled_types(row.get("logging"))) is not None:
        result["enabledLogTypes"] = enabled
    return "cluster", result


def project_archive(operation, *, params, response, error, http_status):
    name = (params or {}).get("name") if operation == DESCRIBE_CLUSTER else None
    params = {"name": name} if cluster_name(name) else {}
    inline = response.get("Error") if isinstance(response, Mapping) else None
    if error is not None or inline is not None or (type(http_status) is int and http_status >= 400):
        code = (error or {}).get("code") or (
            inline.get("Code") if isinstance(inline, Mapping) else None
        )
        return params, None, {"code": aws_error_code(code)}, "error"
    try:
        member, projected = project_read(operation, response, name=name)
    except MalformedNetworkListing:
        return params, None, None, "partial"
    return params, {member: projected}, None, "success"
