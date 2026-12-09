"""Pin phase 1 catalog evidence to the collectors and fact readers."""

from importlib import import_module

from drystone.collect.aws import default_collectors, inventory_collectors
from drystone.phases.loader import get_phase

INVENTORY_REGIONAL_KEYS = frozenset(
    """
    inventory/ec2_instances
    inventory/ec2_vpcs
    inventory/ec2_subnets
    inventory/ec2_security_groups
    inventory/ec2_network_acls
    inventory/ec2_route_tables
    inventory/ec2_internet_gateways
    inventory/ec2_nat_gateways
    inventory/ec2_volumes
    inventory/ec2_addresses
    inventory/elasticloadbalancingv2_load_balancers
    inventory/elasticloadbalancing_load_balancers
    inventory/rds_instances
    inventory/rds_clusters
    inventory/lambda_functions
    inventory/ecs_clusters
    inventory/eks_clusters
    inventory/dynamodb_tables
    inventory/sqs_queues
    inventory/sns_topics
    inventory/ecr_repositories
    inventory/secretsmanager_secrets
    inventory/cloudformation_stacks
    inventory/apigateway_rest_apis
    inventory/apigatewayv2_apis
    inventory/efs_file_systems
    """.split()
)
INVENTORY_GLOBAL_KEYS = frozenset(
    """
    inventory/s3_buckets
    inventory/cloudfront_distributions
    inventory/route53_hosted_zones
    """.split()
)
INVENTORY_KEYS = INVENTORY_REGIONAL_KEYS | INVENTORY_GLOBAL_KEYS | {"inventory/regions"}
NETWORK_KEYS = frozenset(
    """
    ec2/vpcs
    ec2/subnets
    ec2/route_tables
    ec2/internet_gateways
    ec2/egress_only_internet_gateways
    ec2/nat_gateways
    ec2/vpc_peering_connections
    ec2/transit_gateways
    ec2/transit_gateway_vpc_attachments
    ec2/vpn_gateways
    ec2/vpn_connections
    ec2/customer_gateways
    ec2/vpc_endpoints
    """.split()
)
SECURITY_SERVICE_KEYS = frozenset(
    {
        "guardduty/detectors",
        "securityhub/hub",
        "config/recorders",
        "inspector2/account_status",
        "macie2/session",
        "cloudtrail/management_event_coverage",
        "accessanalyzer/analyzers",
    }
)
INVENTORY_FACT = "drystone.facts.inventory:propose_inventory"
NETWORK_FACT = "drystone.facts.network:build_network_map"
SECURITY_FACT = "drystone.facts.security_services:summarize_security_services"

EXPECTED_EVIDENCE_KEYS = {
    "1.1": frozenset({"iam/account_summary"}),
    "1.2": frozenset(
        {
            "organizations/organization",
            "organizations/effective_scps",
            "iam/organizations_features",
        }
    ),
    "1.3": INVENTORY_REGIONAL_KEYS | {"inventory/regions"},
    "1.4": INVENTORY_KEYS,
    "1.5": NETWORK_KEYS,
    "1.6": SECURITY_SERVICE_KEYS,
    "1.7": frozenset(),
    "1.8": frozenset(),
    "1.9": INVENTORY_KEYS,
}
EXPECTED_FACT_BY_ITEM = {
    "1.1": None,
    "1.2": None,
    "1.3": INVENTORY_FACT,
    "1.4": INVENTORY_FACT,
    "1.5": NETWORK_FACT,
    "1.6": SECURITY_FACT,
    "1.7": None,
    "1.8": None,
    "1.9": INVENTORY_FACT,
}


def test_packaged_phase_one_catalog_loads_through_normal_loader():
    phase = get_phase("phase-1")
    assert phase.id == "phase-1"
    assert [item.id for item in phase.items] == [f"1.{number}" for number in range(1, 10)]


def test_phase_one_items_pin_the_expected_evidence_keys():
    phase = get_phase("phase-1")
    actual = {
        item.id: frozenset(reference.key for reference in item.evidence) for item in phase.items
    }
    assert actual == EXPECTED_EVIDENCE_KEYS


def test_every_referenced_key_is_produced_by_a_registered_collector():
    phase = get_phase("phase-1")
    collectors = [*default_collectors(), *inventory_collectors()]
    produced = {key for collector in collectors for key in collector.produces}
    referenced = {reference.key for item in phase.items for reference in item.evidence}
    referenced.update(
        condition.evidence_key for item in phase.items for condition in item.not_applicable_when
    )
    assert referenced <= produced


def test_phase_one_evidence_references_the_expected_pure_facts():
    phase = get_phase("phase-1")
    actual = {
        item.id: {reference.key: reference.facts for reference in item.evidence}
        for item in phase.items
    }
    expected = {
        item_id: {key: ((fact,) if fact else ()) for key in keys}
        for item_id, keys in EXPECTED_EVIDENCE_KEYS.items()
        for fact in (EXPECTED_FACT_BY_ITEM[item_id],)
    }
    assert actual == expected


def test_every_catalog_fact_resolves_to_an_importable_callable():
    phase = get_phase("phase-1")
    for item in phase.items:
        for reference in item.evidence:
            for fact in reference.facts:
                module_name, separator, function_name = fact.partition(":")
                assert separator, f"fact must use module:function format: {fact}"
                function = getattr(import_module(module_name), function_name)
                assert callable(function), f"fact is not callable: {fact}"


def test_every_required_item_except_snapshot_coverage_has_evidence():
    phase = get_phase("phase-1")
    for item in phase.items:
        if item.required and item.id != "1.7":
            assert item.evidence, f"required item {item.id} has no evidence keys"
