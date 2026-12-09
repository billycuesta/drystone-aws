"""Inventory-based endpoint observations and configured firewall coverage."""

from collections import defaultdict
from collections.abc import Mapping

from drystone.core.evidence import CollectionStatus
from drystone.facts.network_paths.endpoints import ENIS, VPC_ENDPOINTS, records, text
from drystone.facts.policy_access import document_access

ENDPOINTS = "drystone.facts.segmentation_services:private_endpoints"
INSPECTION = "drystone.facts.segmentation_services:network_inspection"
VPCS = "ec2/vpcs"
FIREWALLS = "network-firewall/firewalls"
DNS_ASSOCIATIONS = "route53resolver/firewall_rule_group_associations"
BUCKETS = "inventory/s3_buckets"
# Map evidence to endpoint suffixes, not API/client names. Keep the linked
# inventory keys separate from keys read directly from the full snapshot.
ENDPOINT_INVENTORY = {
    BUCKETS: ("s3",),
    "inventory/dynamodb_tables": ("dynamodb",),
    "inventory/secretsmanager_secrets": ("secretsmanager",),
    "inventory/ecr_repositories": ("ecr.api", "ecr.dkr"),
    "inventory/sqs_queues": ("sqs",),
    "inventory/sns_topics": ("sns",),
    "inventory/lambda_functions": ("lambda",),
}
LOG_FILTERS = "cloudwatch/metric_filters"
ENDPOINT_SNAPSHOT = {
    "kms/keys": ("kms",),
    "ssm/parameters": ("ssm",),
    LOG_FILTERS: ("logs",),
}
ENDPOINT_KEYS = (ENIS, VPC_ENDPOINTS, *ENDPOINT_INVENTORY, *ENDPOINT_SNAPSHOT)
INSPECTION_KEYS = (VPCS, FIREWALLS, DNS_ASSOCIATIONS)


def observation(kind, region, vpc, refs, **values):
    return {
        "kind": kind,
        "region": region,
        "vpc": vpc,
        "values": values,
        "evidence_keys": tuple(sorted(set(refs))),
    }


def source_rows(view, key, region):
    saved = view.get((key, region))
    if not saved or saved[0].status is not CollectionStatus.collected:
        return None
    data = saved[0].data
    if key in ENDPOINT_INVENTORY:
        return records(data.get("resources")) if isinstance(data, Mapping) else None
    rows = records(data)
    # CloudWatch persists metric filters, not the log-group listing. Filters
    # prove Logs usage, but an empty filter list cannot rule out log groups.
    if key == LOG_FILTERS and not rows:
        return None
    return rows


def _policy(endpoint):
    document = endpoint.get("PolicyDocument")
    if document is None:
        return "full_access"
    return {"yes": "full_access", "no": "not_full_access", "unknown": "unknown"}[
        document_access(document)
    ]


def private_endpoints(view, _evidence, region):
    eni_ref = (ENIS, region)
    endpoint_ref = (VPC_ENDPOINTS, region)
    interfaces = source_rows(view, *eni_ref)
    endpoints = source_rows(view, *endpoint_ref)
    by_vpc = defaultdict(list)
    for row in endpoints or ():
        by_vpc[text(row.get("VpcId"))].append(row)
    # STS is always available, but this does not establish that the VPC uses it.
    services = {f"com.amazonaws.{region}.sts": ()}
    for key, suffixes in (ENDPOINT_INVENTORY | ENDPOINT_SNAPSHOT).items():
        ref = (key, "global" if key == BUCKETS else region)
        if source_rows(view, *ref):
            services.update((f"com.amazonaws.{region}.{suffix}", (ref,)) for suffix in suffixes)
    for vpc in sorted({text(row.get("VpcId")) for row in interfaces or ()} - {""}):
        local = sorted(by_vpc[vpc], key=lambda row: text(row.get("VpcEndpointId")))
        yield observation(
            "endpoint_vpc",
            region,
            vpc,
            (eni_ref, endpoint_ref, *(ref for refs in services.values() for ref in refs)),
            endpoints=len(local) if endpoints is not None else None,
            services=len(services),
        )
        names = {text(row.get("ServiceName")) for row in local}
        comparison_complete = endpoints is not None and not by_vpc[""] and "" not in names
        for service, refs in sorted(services.items()):
            yield observation(
                "endpoint_service_in_use",
                region,
                vpc,
                (eni_ref, *refs),
                service=service,
                always_available=not refs,
            )
            if comparison_complete and service not in names:
                yield observation(
                    "endpoint_service_missing",
                    region,
                    vpc,
                    (eni_ref, endpoint_ref, *refs),
                    service=service,
                )
        for endpoint in local:
            identifier = text(endpoint.get("VpcEndpointId"))
            policy = _policy(endpoint)
            yield observation(
                "private_endpoint",
                region,
                vpc,
                (eni_ref, endpoint_ref),
                endpoint=identifier,
                service=text(endpoint.get("ServiceName")),
                endpoint_type=text(endpoint.get("VpcEndpointType")),
                policy=policy,
            )
            if identifier and policy == "full_access":
                yield observation(
                    "endpoint_full_access_policy",
                    region,
                    vpc,
                    (eni_ref, endpoint_ref),
                    endpoint=identifier,
                )


def network_inspection(view, _evidence, region):
    fw_ref, dns_ref = (FIREWALLS, region), (DNS_ASSOCIATIONS, region)
    vpc_ref = (VPCS, region)
    firewalls, associations = source_rows(view, *fw_ref), source_rows(view, *dns_ref)
    by_firewall, by_association = defaultdict(list), defaultdict(list)
    for row in firewalls or ():
        by_firewall[text(row.get("VpcId"))].append(row)
    for row in associations or ():
        by_association[text(row.get("VpcId"))].append(row)
    fw_complete = firewalls is not None and not any(row.get("DetailsStatus") for row in firewalls)
    dns_complete = associations is not None and not by_association[""]
    for vpc in sorted({text(row.get("VpcId")) for row in source_rows(view, *vpc_ref) or ()} - {""}):
        local_fw, local_dns = by_firewall[vpc], by_association[vpc]
        yield observation(
            "vpc_inspection",
            region,
            vpc,
            (vpc_ref, fw_ref, dns_ref),
            network_firewall=True if local_fw else False if fw_complete else None,
            dns_firewall=True
            if any(row.get("Status") == "COMPLETE" for row in local_dns)
            else False
            if not local_dns and dns_complete
            else None,
        )
        for row in sorted(local_fw, key=lambda row: text(row.get("FirewallArn"))):
            arn = text(row.get("FirewallArn"))
            yield observation(
                "network_firewall",
                region,
                vpc,
                (fw_ref,),
                firewall=arn,
                policy_arn=text(row.get("FirewallPolicyArn")),
            )
            for subnet in sorted(
                {text(item.get("SubnetId")) for item in records(row.get("SubnetMappings")) or ()}
                - {""}
            ):
                yield observation(
                    "network_firewall_subnet", region, vpc, (fw_ref,), firewall=arn, subnet=subnet
                )
        for row in sorted(
            local_dns,
            key=lambda row: (text(row.get("FirewallRuleGroupId")), text(row.get("Status"))),
        ):
            yield observation(
                "dns_firewall_association",
                region,
                vpc,
                (dns_ref,),
                group=text(row.get("FirewallRuleGroupId")),
                state=text(row.get("Status")),
            )
    for row in sorted(by_firewall[""], key=lambda row: text(row.get("FirewallArn"))):
        yield observation(
            "firewall_without_vpc",
            region,
            "",
            (fw_ref,),
            firewall=text(row.get("FirewallArn")),
        )
