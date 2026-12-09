"""Resolve network path endpoints from saved interface and resource identities."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from drystone.core.evidence import CollectionStatus

ENIS = "ec2/network_interfaces"
GROUPS = "ec2/security_group_rules"
PREFIX_LISTS = "ec2/managed_prefix_lists"
ACLS = "ec2/network_acls"
ROUTES = "ec2/route_tables"
PEERS = "ec2/vpc_peering_connections"
IGWS = "ec2/internet_gateways"
EIGWS = "ec2/egress_only_internet_gateways"
NATS = "ec2/nat_gateways"
TGWS = "ec2/transit_gateways"
VGWS = "ec2/vpn_gateways"
VPC_ENDPOINTS = "ec2/vpc_endpoints"
SUBNETS = "ec2/subnets"
LAMBDA = "lambda/network_configurations"
S3 = "s3/bucket_policies"
DYNAMODB = "dynamodb/resource_policies"

# EC2 can return the snake_case spelling even though botocore models natGateway.
NAT_GATEWAY_INTERFACE_TYPES = frozenset({"natGateway", "nat_gateway"})

EVIDENCE_KEYS = frozenset(
    {
        ENIS,
        GROUPS,
        PREFIX_LISTS,
        ACLS,
        ROUTES,
        PEERS,
        IGWS,
        EIGWS,
        NATS,
        TGWS,
        VGWS,
        VPC_ENDPOINTS,
        SUBNETS,
        LAMBDA,
        S3,
        DYNAMODB,
        "inventory/s3_buckets",
        "inventory/dynamodb_tables",
    }
)


def records(value):
    if isinstance(value, (tuple, list)) and all(isinstance(row, Mapping) for row in value):
        return value
    return None


class Evidence:
    def __init__(self, entries):
        self.entries = {}
        self._prefix_lists = {}
        for entry in entries:
            if entry.key not in EVIDENCE_KEYS:
                continue
            key = (entry.key, entry.region)
            if key in self.entries:
                raise ValueError(f"duplicate network path evidence: {key}")
            self.entries[key] = entry

    def data(self, key, region):
        entry = self.entries.get((key, region))
        return entry.data if entry and entry.status is CollectionStatus.collected else None

    def rows(self, key, region):
        return records(self.data(key, region))

    def prefix_list(self, region, identifier):
        if region not in self._prefix_lists:
            index = {}
            for row in self.rows(PREFIX_LISTS, region) or ():
                if key := text(row.get("PrefixListId")):
                    index[key] = None if key in index else row
            self._prefix_lists[region] = index
        return self._prefix_lists[region].get(identifier)


def text(value):
    return value if isinstance(value, str) else ""


def arn_parts(value):
    fields = text(value).split(":", 5)
    if len(fields) == 6 and fields[0] == "arn" and fields[1] and fields[2] and fields[5]:
        return tuple(fields[2:])
    return None


def group_ids(rows):
    if rows is None or any(not text(row.get("GroupId")) for row in rows):
        return None
    return frozenset(row["GroupId"] for row in rows)


def _arn_id(service, resource):
    prefixes = {
        "lambda": ("function:",),
        "elasticloadbalancing": ("loadbalancer/",),
        "ec2": ("instance/", "network-interface/", "vpc-endpoint/", "natgateway/"),
        "dynamodb": ("table/",),
        "elasticfilesystem": ("mount-target/",),
        "rds": ("db:", "cluster:"),
        "ecs": ("task/",),
    }.get(service, ("",) if service == "s3" else ())
    for prefix in prefixes:
        if resource.startswith(prefix):
            return resource[len(prefix) :]
    return ""


# Patterns are deliberately narrow. A generic description such as "RDSNetworkInterface"
# is not a resource ID. Service principals and account IDs alone are not resource IDs either.
_STRUCTURED_IDS = (
    (r"i-[\w-]+", "ec2"),
    (r"vpce-[\w-]+", "ec2"),
    (r"nat-[\w-]+", "ec2"),
    (r"fsmt-[\w-]+", "elasticfilesystem"),
)
_DESCRIPTIONS = (
    (r"ELB ((?:app|net|gwy)/[\w-]+/[0-9a-f]+|[\w-]+)", "elasticloadbalancing"),
    (r"VPC Endpoint Interface (vpce-[\w-]+)", "ec2"),
    (r"Interface for NAT Gateway (nat-[\w-]+)", "ec2"),
    (r"EFS mount target for .+ \((fsmt-[\w-]+)\)", "elasticfilesystem"),
)


def _attribution(row, region):
    attachment = row.get("Attachment")
    if isinstance(attachment, Mapping) and text(attachment.get("InstanceId")):
        return (
            "ec2",
            attachment["InstanceId"],
            text(attachment.get("InstanceOwnerId") or row.get("OwnerId")),
        ), "attachment"
    requester = text(row.get("RequesterId"))
    if parts := arn_parts(requester):
        service, where, owner, resource = parts
        if where == region and (identifier := _arn_id(service, resource)):
            return (service, identifier, owner), "requester"
    for pattern, service in _STRUCTURED_IDS:
        if re.fullmatch(pattern, requester):
            return (service, requester, text(row.get("OwnerId"))), "requester"
    for pattern, service in _DESCRIPTIONS:
        if match := re.fullmatch(pattern, text(row.get("Description"))):
            return (service, match[1], text(row.get("OwnerId"))), "inferred"
    return None, "unattributed"


@dataclass
class Endpoint:
    region: str
    service: str
    identifier: str
    owner: str = ""
    arn: str = ""
    no_vpc: bool = False
    interfaces: dict = field(default_factory=dict)
    evidence: set = field(default_factory=set)

    def matches(self, selector):
        if parts := arn_parts(selector):
            if self.arn:
                return selector == self.arn
            service, where, account, resource = parts
            return (
                service == self.service
                and (where == self.region or service == "s3")
                and (not self.owner or account == self.owner)
                and _arn_id(service, resource) == self.identifier
            )
        return selector == self.identifier

    def describe(self):
        result = {"id": self.identifier, "service": self.service, "region": self.region}
        if self.owner:
            result["owner"] = self.owner
        if self.arn:
            result["arn"] = self.arn
        if self.interfaces:
            result["interfaces"] = [
                {"id": key, "type": row.get("InterfaceType", "unknown"), "attribution": attribution}
                for key, (row, attribution) in sorted(self.interfaces.items())
            ]
        return result


def _lambda_matches(config, eni):
    if eni.get("InterfaceType") != "lambda" or not isinstance(config, Mapping):
        return False
    subnets, groups = config.get("SubnetIds"), config.get("SecurityGroupIds")
    return (
        bool(text(config.get("VpcId")))
        and config["VpcId"] == eni.get("VpcId")
        and isinstance(subnets, (tuple, list))
        and eni.get("SubnetId") in subnets
        and isinstance(groups, (tuple, list))
        and groups
        and all(isinstance(g, str) for g in groups)
        and group_ids(records(eni.get("Groups"))) == frozenset(groups)
    )


def _vpc_attached(config):
    # ListFunctions exposes VpcConfig; the member can be omitted for non-VPC functions.
    if config is None:
        return False
    if not isinstance(config, Mapping):
        return None
    if config.get("VpcId") or config.get("SubnetIds") or config.get("SecurityGroupIds"):
        return True
    return False


def endpoint_catalog(evidence):
    """Index all saved endpoint identities and their T12 interface attributions."""
    catalog = {}
    interfaces = []
    functions = {}

    def endpoint(region, service, identifier, owner="", arn=""):
        return catalog.setdefault(
            (region, service, identifier, owner), Endpoint(region, service, identifier, owner, arn)
        )

    def add_interface(candidate, row, attribution):
        candidate.interfaces[row["NetworkInterfaceId"]] = (row, attribution)
        candidate.evidence.add((ENIS, candidate.region))

    for key, region in sorted(evidence.entries):
        data = evidence.data(key, region)
        if key == ENIS:
            for row in records(data) or ():
                if identifier := text(row.get("NetworkInterfaceId")):
                    identity, attribution = _attribution(row, region)
                    direct = endpoint(region, "ec2", identifier, text(row.get("OwnerId")))
                    add_interface(direct, row, attribution)
                    if identity:
                        service, resource, owner = identity
                        add_interface(endpoint(region, service, resource, owner), row, attribution)
                    interfaces.append((region, row, identity))
        elif key == LAMBDA:
            for row in records(data) or ():
                if not (identifier := text(row.get("FunctionName"))):
                    continue
                arn = text(row.get("FunctionArn"))
                parts = arn_parts(arn)
                candidate = endpoint(region, "lambda", identifier, parts[2] if parts else "", arn)
                candidate.arn = arn
                candidate.no_vpc = _vpc_attached(row.get("VpcConfig")) is False
                candidate.evidence.add((key, region))
                functions.setdefault(region, []).append((candidate, row.get("VpcConfig")))
        elif key == DYNAMODB and isinstance(data, Mapping):
            for arn in sorted(data):
                if (parts := arn_parts(arn)) and parts[:2] == ("dynamodb", region):
                    candidate = endpoint(
                        region, "dynamodb", _arn_id("dynamodb", parts[3]), parts[2], arn
                    )
                    candidate.no_vpc = True
                    candidate.evidence.add((key, region))
        elif key == S3 or (key.startswith("inventory/") and isinstance(data, Mapping)):
            service, member = (
                ("dynamodb", "TableName") if key.endswith("dynamodb_tables") else ("s3", "Name")
            )
            for row in records(data.get("resources") if isinstance(data, Mapping) else data) or ():
                identifier = text(row.get(member) or (row.get("bucket") if key == S3 else ""))
                if not identifier:
                    continue
                # The full table listing supersedes inventory aliases for the same table.
                matches = [
                    ep
                    for ep in catalog.values()
                    if (ep.region, ep.service, ep.identifier) == (region, service, identifier)
                ]
                candidate = (
                    matches[0] if len(matches) == 1 else endpoint(region, service, identifier)
                )
                candidate.no_vpc = True
                candidate.evidence.add((key, region))

    for region, row, identity in interfaces:
        if identity:
            continue
        for candidate, config in functions.get(region, ()):
            if _lambda_matches(config, row):
                add_interface(candidate, row, "inferred")

    return tuple(candidate for _, candidate in sorted(catalog.items()))


def select_endpoints(catalog, selector):
    if selector.casefold() == "internet":
        return [Endpoint("", "internet", "internet")]
    # A network-interface ARN is distinct from any resource with the same short ID.
    if (parts := arn_parts(selector)) and parts[0] == "ec2":
        resource = parts[3]
        if resource.startswith("network-interface/") != _arn_id("ec2", resource).startswith("eni-"):
            return []
    return [candidate for candidate in catalog if candidate.matches(selector)]


def resolve(evidence, source, destination):
    catalog = endpoint_catalog(evidence)
    return select_endpoints(catalog, source), select_endpoints(catalog, destination)
