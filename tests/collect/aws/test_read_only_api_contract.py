"""Static guard for AWS collector API calls and secret-value operations."""

import ast
from pathlib import Path

import pytest
from botocore import xform_name

COLLECTOR_DIR = Path(__file__).parents[3] / "drystone" / "collect" / "aws"
FORBIDDEN_EXACT = {
    "get_authorization_token",
    "batch_get_image",
    "get_download_url_for_layer",
    "get_secret_value",
    "batch_get_secret_value",
    "get_item",
    "batch_get_item",
    "query",
    "scan",
    "execute_statement",
}
FORBIDDEN_PREFIXES = ("put_", "delete_", "create_", "set_", "get_parameter", "get_object")
# Bucket-level configuration, not an object read.
FORBIDDEN_EXCEPTIONS = {"get_object_lock_configuration"}
READ_ONLY = {
    "accessanalyzer": {"list_analyzers"},
    "accessanalyzer_findings": {"list_analyzers", "list_findings"},
    "certificates": {"list_certificates", "describe_certificate"},
    "cloudtrail": {"describe_trails", "get_event_selectors", "get_trail_status", "list_buckets"},
    "cloudwatch": {"describe_alarms", "describe_log_groups", "describe_metric_filters"},
    "direct_connect": {
        "describe_connections",
        "describe_virtual_interfaces",
        "describe_direct_connect_gateways",
        "describe_direct_connect_gateway_associations",
        "describe_direct_connect_gateway_attachments",
    },
    "dynamodb": {"list_tables", "get_resource_policy"},
    "ec2": {"describe_launch_templates", "describe_launch_template_versions"},
    "ecr": {
        "describe_repositories",
        "get_repository_policy",
        "get_lifecycle_policy",
        "get_registry_scanning_configuration",
        "describe_images",
        "describe_image_scan_findings",
    },
    "ecs": {
        "list_clusters",
        "describe_clusters",
        "list_tasks",
        "describe_tasks",
        "describe_task_definition",
    },
    "iam": {
        "generate_credential_report",
        "get_credential_report",
        "get_account_password_policy",
        "list_saml_providers",
        "get_saml_provider",
        "list_open_id_connect_providers",
        "get_open_id_connect_provider",
        "list_access_keys",
        "get_access_key_last_used",
        "list_virtual_mfa_devices",
        "list_mfa_devices",
        "get_policy",
        "get_policy_version",
        "get_account_authorization_details",
        "list_roles",
    },
    "identity_center": {"list_instances"},
    "inspector_coverage": {"list_coverage"},
    "inspector_findings": {"list_findings"},
    "inventory": {
        "describe_regions",
        "describe_instances",
        "describe_vpcs",
        "describe_subnets",
        "describe_security_groups",
        "describe_network_acls",
        "describe_route_tables",
        "describe_internet_gateways",
        "describe_nat_gateways",
        "describe_volumes",
        "describe_addresses",
        "describe_load_balancers",
        "describe_db_instances",
        "describe_db_clusters",
        "list_functions",
        "list_clusters",
        "list_tables",
        "list_queues",
        "list_topics",
        "describe_repositories",
        "list_secrets",
        "list_stacks",
        "get_rest_apis",
        "get_apis",
        "describe_file_systems",
        "list_buckets",
        "list_distributions",
        "list_hosted_zones",
    },
    "network_connections": {
        "describe_load_balancers",
        "describe_transit_gateway_attachments",
        "describe_transit_gateway_route_tables",
        "search_transit_gateway_routes",
        "describe_vpc_endpoint_service_configurations",
        "describe_vpc_endpoint_service_permissions",
    },
    "load_balancers": {
        "describe_load_balancers",
        "describe_listeners",
        "describe_listener_certificates",
        "describe_rules",
        "describe_target_groups",
        "describe_target_health",
        "describe_ssl_policies",
        "describe_load_balancer_policies",
    },
    "network_path_evidence": {
        "describe_managed_prefix_lists",
        "get_managed_prefix_list_entries",
        "describe_security_group_rules",
        "describe_network_acls",
        "describe_network_interfaces",
        "list_functions",
    },
    "network_firewall": {"list_firewalls", "describe_firewall"},
    "route53_dns_firewall": {"list_firewall_rule_group_associations"},
    "route53_records": {"list_hosted_zones", "list_resource_record_sets"},
    "network_topology": {
        "describe_vpcs",
        "describe_subnets",
        "describe_route_tables",
        "describe_internet_gateways",
        "describe_egress_only_internet_gateways",
        "describe_nat_gateways",
        "describe_vpc_peering_connections",
        "describe_transit_gateways",
        "describe_transit_gateway_vpc_attachments",
        "describe_vpn_gateways",
        "describe_vpn_connections",
        "describe_customer_gateways",
        "describe_vpc_endpoints",
    },
    "kms": {
        "list_keys",
        "describe_key",
        "get_key_rotation_status",
        "list_key_policies",
        "get_key_policy",
        "list_grants",
    },
    "kms_aliases": {"list_aliases"},
    "organizations": {
        "describe_organization",
        "list_parents",
        "list_policies_for_target",
        "describe_policy",
    },
    "rds": {"describe_db_instances", "describe_db_clusters"},
    "s3": {
        "list_buckets",
        "get_bucket_location",
        "get_bucket_policy",
        "get_bucket_versioning",
        "get_object_lock_configuration",
    },
    "api_exposure": {
        "get_rest_apis",
        "get_resources",
        "get_apis",
        "get_routes",
        "get_integrations",
        "list_functions",
        "list_function_url_configs",
        "list_graphql_apis",
    },
    "edge": {
        "list_distributions",
        "list_web_acls",
        "list_resources_for_web_acl",
        "get_domain_names",
        "get_rest_apis",
        "get_apis",
        "get_stages",
    },
    "eks_clusters": {"list_clusters", "describe_cluster"},
    "deployment_chain": {"list_pipelines", "get_pipeline", "list_projects", "batch_get_projects"},
    "instance_access": {"describe_instance_information", "describe_key_pairs"},
    "managed_exposure": {"describe_db_instances", "list_clusters", "describe_cluster"},
    "public_storage": {
        "list_buckets",
        "get_bucket_location",
        "get_public_access_block",
        "get_bucket_acl",
        "get_bucket_website",
        "list_access_points",
        "get_access_point",
        "describe_snapshots",
        "describe_snapshot_attribute",
        "describe_images",
        "describe_image_attribute",
        "describe_db_snapshots",
        "describe_db_snapshot_attributes",
        "describe_db_cluster_snapshots",
        "describe_db_cluster_snapshot_attributes",
    },
    "secretsmanager": {"list_secrets", "describe_secret", "get_resource_policy"},
    "events": {"list_event_buses", "list_rules", "list_targets_by_rule"},
    "ssm": {"describe_parameters"},
    "security_services": {
        "list_detectors",
        "get_detector",
        "describe_hub",
        "get_enabled_standards",
        "describe_configuration_recorders",
        "describe_configuration_recorder_status",
        "batch_get_account_status",
        "get_macie_session",
    },
}


def _assigned_names(target):
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return set().union(*(_assigned_names(item) for item in target.elts))
    return set()


def _forbidden_operation(method):
    return method not in FORBIDDEN_EXCEPTIONS and (
        method in FORBIDDEN_EXACT or method.startswith(FORBIDDEN_PREFIXES)
    )


def source_violations(source_text, service):
    """Return unapproved AWS dispatches in one collector source string."""
    tree = ast.parse(source_text)
    aliases = {"client", "home_client"}
    for _ in range(len(list(ast.walk(tree))) + 1):
        added = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if isinstance(value, ast.Name) and value.id in aliases:
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        added.update(_assigned_names(target))
        if added <= aliases:
            break
        aliases.update(added)

    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}

    def literal_safe_dispatch(node):
        if len(node.args) < 2 or not isinstance(node.args[1], ast.Name):
            return False
        parameter = node.args[1].id
        function = parents.get(node)
        while function is not None and not isinstance(
            function, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            function = parents.get(function)
        if function is None:
            return False
        calls = [
            candidate
            for candidate in ast.walk(tree)
            if isinstance(candidate, ast.Call)
            and (
                isinstance(candidate.func, ast.Name)
                and candidate.func.id == function.name
                or isinstance(candidate.func, ast.Attribute)
                and candidate.func.attr == function.name
            )
        ]
        values = [
            next((keyword.value for keyword in call.keywords if keyword.arg == parameter), None)
            for call in calls
        ]
        return bool(values) and all(
            isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value in READ_ONLY.get(service, set())
            for value in values
        )

    def operation_name(node):
        if isinstance(node, ast.Attribute):
            return xform_name(node.attr)
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            return None
        method = xform_name(node.value)
        if method in FORBIDDEN_EXACT or method.startswith("get_"):
            return method
        # A PascalCase mutation-like literal such as CreateDate can be a response
        # field. For mutations, normalize API names only in dispatch arguments.
        parent = parents.get(node)
        call = parents.get(parent) if isinstance(parent, ast.keyword) else parent
        if isinstance(call, ast.Call) and (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in {"get_paginator", "_make_api_call"}
            or isinstance(call.func, ast.Name)
            and call.func.id in {"getattr", "collect_paginated", "collect_paginated_multi"}
        ):
            return method
        return node.value

    def permitted_plaintext_read(node):
        call = parents.get(node)
        return (
            service == "ssm_credential_markers"
            and isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "client"
            and node.attr == "get_parameters"
            and isinstance(call, ast.Call)
            and call.func is node
            and not call.args
            and len(call.keywords) == 2
            and {kw.arg for kw in call.keywords} == {"Names", "WithDecryption"}
            and any(
                kw.arg == "WithDecryption"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is False
                for kw in call.keywords
            )
        )

    violations = []
    for node in ast.walk(tree):
        # Independent of the allowlist and receiver name.
        operation = operation_name(node)
        if (
            operation is not None
            and _forbidden_operation(operation)
            and not permitted_plaintext_read(node)
        ):
            violations.append(f"line {node.lineno}: forbidden operation {operation}")
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute):
            receiver = node.func.value
            if isinstance(receiver, ast.Name) and receiver.id in aliases:
                method = node.func.attr.lower()
                if method == "get_paginator":
                    operation = (
                        node.args[0].value
                        if node.args and isinstance(node.args[0], ast.Constant)
                        else None
                    )
                    if not isinstance(operation, str) or operation not in READ_ONLY.get(
                        service, set()
                    ):
                        violations.append(f"line {node.lineno}: invalid paginator dispatch")
                elif method not in READ_ONLY.get(service, set()):
                    violations.append(f"line {node.lineno}: unapproved client method {method}")
        elif isinstance(node.func, ast.Name) and node.func.id == "getattr":
            if node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in aliases:
                if not literal_safe_dispatch(node):
                    violations.append(f"line {node.lineno}: unsupported dynamic client dispatch")
        elif isinstance(node.func, ast.Subscript):
            receiver = node.func.value
            if isinstance(receiver, ast.Name) and receiver.id in aliases:
                violations.append(f"line {node.lineno}: unsupported indexed client dispatch")
        elif isinstance(node.func, ast.Name) and node.func.id in {
            "collect_paginated",
            "collect_paginated_multi",
        }:
            operation_arg = next((kw.value for kw in node.keywords if kw.arg == "operation"), None)
            operation = operation_arg.value if isinstance(operation_arg, ast.Constant) else None
            if not isinstance(operation, str):
                violations.append(f"line {node.lineno}: dynamic paginator operation")
            elif operation not in READ_ONLY.get(service, set()):
                violations.append(f"line {node.lineno}: unapproved paginator operation {operation}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            receiver = node.value
            parent = parents.get(node)
            if (
                isinstance(receiver, ast.Name)
                and receiver.id in aliases
                and not (isinstance(parent, ast.Call) and parent.func is node)
            ):
                violations.append(f"line {node.lineno}: indirect client method reference")
        elif isinstance(node, ast.Subscript):
            receiver = node.value
            parent = parents.get(node)
            if (
                isinstance(receiver, ast.Name)
                and receiver.id in aliases
                and not (isinstance(parent, ast.Call) and parent.func is node)
            ):
                violations.append(f"line {node.lineno}: indirect indexed client dispatch")
    return violations


@pytest.mark.parametrize(
    "snippet",
    [
        "client.delete_repository()",
        "other = client\nother.delete_repository()",
        "client.get_paginator('delete_repository')",
        "collect_paginated(ctx, client=client, operation='delete_repository')",
        "getattr(client, operation)()",
        "client[operation]()",
        "call = client.delete_repository\ncall()",
        "collect_paginated(ctx, client=client, operation=operation)",
    ],
)
def test_synthetic_unsafe_dispatch_is_rejected(snippet):
    assert source_violations(snippet, "ecr")


def test_synthetic_read_only_dispatch_is_accepted():
    source = (
        "client.describe_repositories()\n"
        "collect_paginated(ctx, client=client, operation='describe_images')"
    )
    assert source_violations(source, "ecr") == []
    static_getattr = (
        "def helper(client, operation): return getattr(client, operation)()\n"
        "helper(client, operation='describe_repositories')"
    )
    assert source_violations(static_getattr, "ecr") == []


@pytest.mark.parametrize(
    "operation",
    [
        "get_secret_value",
        "get_parameter",
        "get_parameters",
        "get_parameters_by_path",
        "get_object",
        "get_object_attributes",
        "get_object_version",
        "get_item",
        "batch_get_item",
        "query",
        "scan",
        "execute_statement",
        "delete_bucket_policy",
    ],
)
def test_forbidden_operations_cannot_be_allowlisted(operation, monkeypatch):
    monkeypatch.setitem(READ_ONLY, "s3", READ_ONLY["s3"] | {operation})
    api_name = "".join(word.title() for word in operation.split("_"))
    for source in (
        f"connection.{operation}()",
        f"client.get_paginator('{operation}')",
        f"def helper(client, op): return getattr(client, op)()\nhelper(client, op='{operation}')",
        f"connection._make_api_call('{api_name}', {{}})",
    ):
        assert source_violations(source, "s3"), source


def test_security_services_actions_are_explicitly_pinned():
    from drystone.collect.aws.security_services import SecurityServicesCollector

    assert SecurityServicesCollector.produces == {
        "guardduty/detectors": ("guardduty:ListDetectors", "guardduty:GetDetector"),
        "securityhub/hub": ("securityhub:DescribeHub", "securityhub:GetEnabledStandards"),
        "config/recorders": (
            "config:DescribeConfigurationRecorders",
            "config:DescribeConfigurationRecorderStatus",
        ),
        "inspector2/account_status": ("inspector2:BatchGetAccountStatus",),
        "inspector2/coverage": ("inspector2:BatchGetAccountStatus", "inspector2:ListCoverage"),
        "inspector2/findings": (
            "inspector2:BatchGetAccountStatus",
            "inspector2:ListFindings",
        ),
        "macie2/session": ("macie2:GetMacieSession",),
    }


def test_trail_destination_s3_actions_are_explicitly_pinned():
    from drystone.collect.aws import TrailBucketDestinationsCollector

    assert TrailBucketDestinationsCollector.produces == {
        "s3/trail_destinations": (
            "s3:GetBucketLocation",
            "s3:GetBucketPolicy",
            "s3:GetBucketVersioning",
            "s3:GetBucketObjectLockConfiguration",
        ),
    }


def test_aws_collectors_only_call_approved_read_operations():
    violations = []
    for source in sorted(COLLECTOR_DIR.glob("*.py")):
        violations.extend(
            f"{source.name}: {violation}"
            for violation in source_violations(source.read_text(encoding="utf-8"), source.stem)
        )
    assert violations == []


# Read-only API declaration for the inventory-dependent AMI collector.
READ_ONLY["ec2_images"] = {"describe_images"}


def test_deployment_chain_actions_are_explicitly_pinned():
    from drystone.collect.aws import DeploymentChainCollector

    assert DeploymentChainCollector.produces == {
        "codepipeline/pipelines": ("codepipeline:ListPipelines", "codepipeline:GetPipeline"),
        "codebuild/projects": ("codebuild:ListProjects", "codebuild:BatchGetProjects"),
    }


READ_ONLY["store_settings"] = {
    "list_buckets",
    "get_bucket_location",
    "get_bucket_encryption",
    "get_bucket_versioning",
    "get_object_lock_configuration",
    "get_bucket_lifecycle_configuration",
    "get_bucket_tagging",
    "list_tables",
    "describe_table",
    "describe_continuous_backups",
    "describe_time_to_live",
    "list_tags_of_resource",
    "list_queues",
    "get_queue_attributes",
    "list_queue_tags",
    "list_topics",
    "get_topic_attributes",
    "list_tags_for_resource",
}


def test_store_settings_actions_are_explicitly_pinned():
    from drystone.collect.aws import (
        BucketSettingsCollector,
        QueueSettingsCollector,
        TableSettingsCollector,
        TopicSettingsCollector,
    )

    assert BucketSettingsCollector.produces == {
        "s3/bucket_settings": (
            "s3:ListAllMyBuckets",
            "s3:GetBucketLocation",
            "s3:GetEncryptionConfiguration",
            "s3:GetBucketVersioning",
            "s3:GetBucketObjectLockConfiguration",
            "s3:GetLifecycleConfiguration",
            "s3:GetBucketTagging",
        ),
    }
    assert TableSettingsCollector.produces == {
        "dynamodb/table_settings": (
            "dynamodb:ListTables",
            "dynamodb:DescribeTable",
            "dynamodb:DescribeContinuousBackups",
            "dynamodb:DescribeTimeToLive",
            "dynamodb:ListTagsOfResource",
        ),
    }
    assert QueueSettingsCollector.produces == {
        "sqs/queue_settings": (
            "sqs:ListQueues",
            "sqs:GetQueueAttributes",
            "sqs:ListQueueTags",
        ),
    }
    assert TopicSettingsCollector.produces == {
        "sns/topic_settings": (
            "sns:ListTopics",
            "sns:GetTopicAttributes",
            "sns:ListTagsForResource",
        ),
    }


READ_ONLY["rds_store_settings"] = {
    "describe_db_instances",
    "describe_db_clusters",
    "describe_db_parameters",
    "describe_db_cluster_parameters",
}
READ_ONLY["ebs_store_settings"] = {
    "describe_volumes",
    "get_ebs_encryption_by_default",
    "get_ebs_default_kms_key_id",
}
READ_ONLY["efs_store_settings"] = {"describe_file_systems", "describe_backup_policy"}
READ_ONLY["backup_store_settings"] = {
    "list_backup_plans",
    "get_backup_plan",
    "list_backup_vaults",
    "list_protected_resources",
}


def test_store_settings_part_2_actions_are_explicitly_pinned():
    from drystone.collect.aws import default_collectors

    assert {
        c.service: c.produces
        for c in default_collectors()
        if c.service
        in {
            "rds_store_settings",
            "ebs_store_settings",
            "efs_store_settings",
            "backup_store_settings",
        }
    } == {
        "rds_store_settings": {
            "rds/instance_settings": ("rds:DescribeDBInstances",),
            "rds/cluster_settings": ("rds:DescribeDBClusters",),
            "rds/transit_parameters": (
                "rds:DescribeDBInstances",
                "rds:DescribeDBClusters",
                "rds:DescribeDBParameters",
                "rds:DescribeDBClusterParameters",
            ),
        },
        "ebs_store_settings": {
            "ec2/volume_settings": ("ec2:DescribeVolumes",),
            "ec2/volume_encryption_defaults": (
                "ec2:GetEbsEncryptionByDefault",
                "ec2:GetEbsDefaultKmsKeyId",
            ),
        },
        "efs_store_settings": {
            "efs/file_system_settings": (
                "elasticfilesystem:DescribeFileSystems",
                "elasticfilesystem:DescribeBackupPolicy",
            ),
        },
        "backup_store_settings": {
            "backup/plans": ("backup:ListBackupPlans", "backup:GetBackupPlan"),
            "backup/vaults": ("backup:ListBackupVaults",),
            "backup/protected_resources": ("backup:ListProtectedResources",),
        },
    }


READ_ONLY["credential_markers"] = {
    "list_functions",
    "get_function_configuration",
    "describe_instances",
    "describe_instance_attribute",
    "describe_launch_templates",
    "describe_launch_template_versions",
    "list_task_definitions",
    "describe_task_definition",
    "describe_job_definitions",
    "list_projects",
    "batch_get_projects",
    "describe_stacks",
}
READ_ONLY["ssm_credential_markers"] = {"describe_parameters", "get_parameters"}
READ_ONLY["ssm_patch_states"] = {"describe_instance_information", "describe_instance_patch_states"}


def test_credential_actions_are_explicitly_pinned():
    from drystone.collect.aws import default_collectors

    assert {
        key: actions
        for collector in default_collectors()
        for key, actions in collector.produces.items()
        if key.endswith("credential_markers")
    } == {
        "lambda/credential_markers": ("lambda:ListFunctions", "lambda:GetFunctionConfiguration"),
        "ec2/instance_credential_markers": (
            "ec2:DescribeInstances",
            "ec2:DescribeInstanceAttribute",
        ),
        "ec2/template_credential_markers": (
            "ec2:DescribeLaunchTemplates",
            "ec2:DescribeLaunchTemplateVersions",
        ),
        "ecs/credential_markers": ("ecs:ListTaskDefinitions", "ecs:DescribeTaskDefinition"),
        "batch/credential_markers": ("batch:DescribeJobDefinitions",),
        "codebuild/credential_markers": ("codebuild:ListProjects", "codebuild:BatchGetProjects"),
        "cloudformation/credential_markers": ("cloudformation:DescribeStacks",),
        "ssm/credential_markers": ("ssm:DescribeParameters", "ssm:GetParameters"),
    }


def test_get_parameters_exception_is_limited_to_dedicated_non_decrypting_direct_read(monkeypatch):
    module = "ssm_credential_markers"
    allowed = "client.get_parameters(Names=batch, WithDecryption=False)"
    assert source_violations(allowed, module) == []
    for service in (set(READ_ONLY) | {"unregistered"}) - {module}:
        monkeypatch.setitem(READ_ONLY, service, READ_ONLY.get(service, set()) | {"get_parameters"})
        assert source_violations(allowed, service)
    for snippet in (
        "client.get_parameters(Names=batch)",
        "client.get_parameters(Names=batch, WithDecryption=True)",
        "client.get_parameters(Names=batch, WithDecryption=decrypt)",
        "client.get_parameters(Names=batch, WithDecryption=0)",
        "client.get_parameters(Names=batch, **options)",
        "client.get_paginator('get_parameters')",
        "client._make_api_call('GetParameters', options)",
        "getattr(client, 'get_parameters')(Names=batch, WithDecryption=False)",
    ):
        assert source_violations(snippet, module), snippet
    for operation in (
        "get_parameter",
        "get_parameters_by_path",
        "get_parameter_history",
        "get_secret_value",
        "batch_get_secret_value",
    ):
        monkeypatch.setitem(READ_ONLY, module, READ_ONLY[module] | {operation})
        assert source_violations(f"client.{operation}(WithDecryption=False)", module)


READ_ONLY["bucket_replication"] = {"list_buckets", "get_bucket_location", "get_bucket_replication"}


def test_bucket_replication_actions_are_explicitly_pinned():
    from drystone.collect.aws import BucketReplicationCollector

    assert BucketReplicationCollector.produces == {
        "s3/bucket_replication": (
            "s3:ListAllMyBuckets",
            "s3:GetBucketLocation",
            "s3:GetReplicationConfiguration",
        ),
    }


READ_ONLY["access_point_sharing"] = {"list_access_points", "get_access_point_policy"}


def test_access_point_sharing_actions_are_explicitly_pinned():
    from drystone.collect.aws import AccessPointSharingCollector

    assert AccessPointSharingCollector.produces == {
        "s3/access_point_sharing": ("s3:ListAccessPoints", "s3:GetAccessPointPolicy"),
    }


READ_ONLY["log_retention"] = {"describe_log_groups"}


def test_log_retention_actions_are_explicitly_pinned():
    from drystone.collect.aws import LogRetentionCollector

    assert LogRetentionCollector.produces == {
        "logs/log_group_retention": ("logs:DescribeLogGroups",),
    }


READ_ONLY["macie"] = {"list_classification_jobs", "get_finding_statistics"}


def test_macie_discovery_actions_are_explicitly_pinned():
    from drystone.collect.aws import MacieDiscoveryCollector

    assert MacieDiscoveryCollector.produces == {
        "macie2/classification_jobs": ("macie2:ListClassificationJobs",),
        "macie2/finding_statistics": ("macie2:GetFindingStatistics",),
    }


READ_ONLY["topic_subscriptions"] = {"list_topics", "list_subscriptions_by_topic"}
READ_ONLY["rds_event_subscriptions"] = {"describe_event_subscriptions"}
READ_ONLY["directory_event_topics"] = {"describe_directories", "describe_event_topics"}
READ_ONLY["detection_findings"] = {
    "list_detectors",
    "get_detector",
    "get_findings_statistics",
    "get_findings",
    "describe_compliance_by_config_rule",
    "describe_delivery_channels",
    "describe_delivery_channel_status",
    "describe_configuration_aggregators",
}


READ_ONLY["log_sources"] = {
    "describe_flow_logs",
    "describe_load_balancers",
    "describe_load_balancer_attributes",
    "list_distributions",
    "get_distribution_config",
    "list_logging_configurations",
    "get_rest_apis",
    "get_stages",
    "get_apis",
    "list_buckets",
    "get_bucket_location",
    "get_bucket_logging",
    "list_functions",
}


def test_log_source_actions_are_explicitly_pinned():
    from drystone.collect.aws.log_sources import (
        API_STAGE_LOGGING,
        BUCKET_LOGGING,
        CLOUDFRONT_LOGGING,
        CLOUDFRONT_WAF_LOGGING,
        ELB_LOGGING,
        ELBV2_LOGGING,
        FLOW_LOGS,
        FUNCTION_LOGGING,
        WAF_LOGGING,
        ApiStageLoggingCollector,
        BucketLoggingCollector,
        ClassicLoadBalancerLoggingCollector,
        CloudFrontLoggingCollector,
        CloudFrontWafLoggingCollector,
        FlowLogsCollector,
        FunctionLoggingCollector,
        LoadBalancerLoggingCollector,
        WafLoggingCollector,
    )

    declared = {
        key: calls
        for collector in (
            FlowLogsCollector,
            LoadBalancerLoggingCollector,
            ClassicLoadBalancerLoggingCollector,
            CloudFrontLoggingCollector,
            WafLoggingCollector,
            CloudFrontWafLoggingCollector,
            ApiStageLoggingCollector,
            BucketLoggingCollector,
            FunctionLoggingCollector,
        )
        for key, calls in collector.produces.items()
    }
    assert declared == {
        FLOW_LOGS: ("ec2:DescribeFlowLogs",),
        ELBV2_LOGGING: (
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeLoadBalancerAttributes",
        ),
        ELB_LOGGING: (
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeLoadBalancerAttributes",
        ),
        CLOUDFRONT_LOGGING: ("cloudfront:ListDistributions", "cloudfront:GetDistributionConfig"),
        WAF_LOGGING: ("wafv2:ListLoggingConfigurations",),
        CLOUDFRONT_WAF_LOGGING: ("wafv2:ListLoggingConfigurations",),
        API_STAGE_LOGGING: ("apigateway:GET",),
        BUCKET_LOGGING: (
            "s3:ListAllMyBuckets",
            "s3:GetBucketLocation",
            "s3:GetBucketLogging",
        ),
        FUNCTION_LOGGING: ("lambda:ListFunctions",),
    }
