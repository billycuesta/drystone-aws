"""Review decisions for AWS routes in RawApiRecorder.

Keys are (recorder collector label, botocore service, botocore operation).
These tables are checked by the coverage test; they do not change capture behavior.
"""

# These operations must use closed projections rather than generic redaction.
REQUIRED_PROJECTIONS = frozenset(
    {
        ("access-analyzer", "accessanalyzer", "ListAnalyzers"),
        ("cloudwatch", "cloudwatch", "DescribeAlarms"),
        ("cloudwatch", "logs", "DescribeMetricFilters"),
        ("directory_event_topics", "ds", "DescribeDirectories"),
        ("ec2", "ec2", "DescribeCustomerGateways"),
        ("ec2", "ec2", "DescribeEgressOnlyInternetGateways"),
        ("ec2", "ec2", "DescribeInternetGateways"),
        ("ec2", "ec2", "DescribeNatGateways"),
        ("ec2", "ec2", "DescribeRouteTables"),
        ("ec2", "ec2", "DescribeSubnets"),
        ("ec2", "ec2", "DescribeTransitGatewayVpcAttachments"),
        ("ec2", "ec2", "DescribeTransitGateways"),
        ("ec2", "ec2", "DescribeVpcEndpoints"),
        ("ec2", "ec2", "DescribeVpcPeeringConnections"),
        ("ec2", "ec2", "DescribeVpcs"),
        ("ec2", "ec2", "DescribeVpnConnections"),
        ("ec2", "ec2", "DescribeVpnGateways"),
        ("ecr", "ecr", "DescribeImageScanFindings"),
        ("ecr", "ecr", "GetLifecyclePolicy"),
        ("ecr", "ecr", "GetRepositoryPolicy"),
        ("events", "events", "ListEventBuses"),
        ("events", "events", "ListRules"),
        ("events", "events", "ListTargetsByRule"),
        ("iam", "iam", "GetAccessKeyLastUsed"),
        ("iam", "iam", "GetAccountAuthorizationDetails"),
        ("iam", "iam", "GetCredentialReport"),
        ("iam", "iam", "GetOpenIDConnectProvider"),
        ("iam", "iam", "GetPolicy"),
        ("iam", "iam", "GetPolicyVersion"),
        ("iam", "iam", "GetSAMLProvider"),
        ("iam", "iam", "ListAccessKeys"),
        ("iam", "iam", "ListMFADevices"),
        ("iam", "iam", "ListRoles"),
        ("iam", "iam", "ListVirtualMFADevices"),
        ("inventory", "apigateway", "GetRestApis"),
        ("inventory", "apigatewayv2", "GetApis"),
        ("inventory", "cloudformation", "ListStacks"),
        ("inventory", "ec2", "DescribeAddresses"),
        ("inventory", "ec2", "DescribeInternetGateways"),
        ("inventory", "ec2", "DescribeNatGateways"),
        ("inventory", "ec2", "DescribeRouteTables"),
        ("inventory", "ec2", "DescribeSecurityGroups"),
        ("inventory", "ec2", "DescribeSubnets"),
        ("inventory", "ec2", "DescribeVolumes"),
        ("inventory", "ec2", "DescribeVpcs"),
        ("inventory", "efs", "DescribeFileSystems"),
        ("inventory", "elb", "DescribeLoadBalancers"),
        ("inventory", "elbv2", "DescribeLoadBalancers"),
        ("inventory", "rds", "DescribeDBClusters"),
        ("inventory", "rds", "DescribeDBInstances"),
        ("inventory", "secretsmanager", "ListSecrets"),
        ("inventory_global", "cloudfront", "ListDistributions"),
        ("inventory_global", "route53", "ListHostedZones"),
        ("inventory_global", "s3", "ListBuckets"),
        ("kms", "kms", "DescribeKey"),
        ("kms", "kms", "GetKeyPolicy"),
        ("kms", "kms", "ListGrants"),
        ("organizations", "organizations", "DescribePolicy"),
        ("organizations", "organizations", "ListPoliciesForTarget"),
        ("rds_event_subscriptions", "rds", "DescribeEventSubscriptions"),
        ("secretsmanager", "secretsmanager", "DescribeSecret"),
        ("secretsmanager", "secretsmanager", "GetResourcePolicy"),
        ("secretsmanager", "secretsmanager", "ListSecrets"),
        ("security-services", "config", "DescribeConfigurationRecorderStatus"),
        ("security-services", "guardduty", "GetDetector"),
        ("security-services", "inspector2", "BatchGetAccountStatus"),
        ("security-services", "securityhub", "GetEnabledStandards"),
        ("sso-admin", "sso-admin", "ListInstances"),
    }
)

# Routine identifiers, bounded status/configuration and pagination are not sensitive
# payloads on their own. Approval is specific to the collector and the modeled response.
SAFE_AS_RETURNED = {
    ("cloudwatch", "logs", "DescribeLogGroups"): "Log group metadata only, no log content.",
    ("directory_event_topics", "ds", "DescribeEventTopics"): "Topic links and status only.",
    ("ec2", "ec2", "DescribeRegions"): "AWS regions, public endpoints and opt-in flags only.",
    ("ecr", "ecr", "DescribeImages"): "Image IDs, lifecycle metadata and scan counts only.",
    ("ecr", "ecr", "DescribeRepositories"): "Repository metadata, not content or policies.",
    ("ecr", "ecr", "GetRegistryScanningConfiguration"): "Scan modes and repository filters only.",
    ("iam", "iam", "GenerateCredentialReport"): "Generation status, not the credential report.",
    ("iam", "iam", "GetAccountPasswordPolicy"): "Password rules, not user passwords.",
    ("iam", "iam", "GetAccountSummary"): "Account limits and aggregate counts only.",
    ("iam", "iam", "ListOpenIDConnectProviders"): "Provider identifiers only.",
    ("iam", "iam", "ListOrganizationsFeatures"): "Organization ID and enabled features only.",
    ("iam", "iam", "ListSAMLProviders"): "Provider identifiers and dates, no SAML documents.",
    ("inventory", "dynamodb", "ListTables"): "Table names, not items or table policies.",
    ("inventory", "ecr", "DescribeRepositories"): "Repository metadata, not content or policies.",
    ("inventory", "eks", "ListClusters"): "Cluster names, not configuration.",
    ("inventory", "sns", "ListTopics"): "Topic identifiers, not subscriptions or messages.",
    ("inventory", "sqs", "ListQueues"): "Queue URLs, not attributes or messages.",
    ("kms", "kms", "GetKeyRotationStatus"): "Key ID and rotation schedule, not key material.",
    ("kms", "kms", "ListKeyPolicies"): "Policy names, not documents.",
    ("kms", "kms", "ListKeys"): "Key identifiers, not key material.",
    ("organizations", "organizations", "ListParents"): "Parent identifiers and types only.",
    ("security-services", "config", "DescribeConfigurationRecorders"): "Recorder settings only.",
    ("security-services", "guardduty", "ListDetectors"): "Detector identifiers, no findings.",
    ("security-services", "macie2", "GetMacieSession"): "Session status and settings, no findings.",
    ("security-services", "securityhub", "DescribeHub"): "Hub identity and activation flags only.",
}

# Routes whose real collector never hands the original AWS response to the central
# recorder. A private reader (CredentialRead) or an archive adapter captures only the
# closed projection, so the central projection rule does not apply. Each entry names the
# guard that the collector installs and the existing test that proves a synthetic sensitive
# reply does not reach the raw archive through take_snapshot.
_READER = "drystone.collect.aws._credential_reads:CredentialRead"
_MARKERS = (
    "tests/collect/aws/test_credential_markers.py",
    "test_only_markers_reach_snapshot_logs_and_model",
)
COLLECTOR_PROTECTED = {
    ("lambda_credential_markers", "lambda", "ListFunctions"): (
        _READER,
        "Function names for navigation; markers only.",
        _MARKERS,
    ),
    ("lambda_credential_markers", "lambda", "GetFunctionConfiguration"): (
        _READER,
        "Environment and configuration read; markers only.",
        _MARKERS,
    ),
    ("ssm_credential_markers", "ssm", "DescribeParameters"): (
        _READER,
        "Parameter metadata read; markers only.",
        _MARKERS,
    ),
    ("ssm_credential_markers", "ssm", "GetParameters"): (
        _READER,
        "Plaintext String values read in memory; markers only.",
        _MARKERS,
    ),
    ("ecs_credential_markers", "ecs", "ListTaskDefinitions"): (
        _READER,
        "Task definition ARNs for navigation; markers only.",
        _MARKERS,
    ),
    ("ecs_credential_markers", "ecs", "DescribeTaskDefinition"): (
        _READER,
        "Container environment read; markers only.",
        _MARKERS,
    ),
    ("codebuild_credential_markers", "codebuild", "ListProjects"): (
        _READER,
        "Project names for navigation; markers only.",
        _MARKERS,
    ),
    ("codebuild_credential_markers", "codebuild", "BatchGetProjects"): (
        _READER,
        "Build environment read; markers only.",
        _MARKERS,
    ),
    ("batch_credential_markers", "batch", "DescribeJobDefinitions"): (
        _READER,
        "Job parameters and environment read; markers only.",
        _MARKERS,
    ),
    ("cloudformation_credential_markers", "cloudformation", "DescribeStacks"): (
        _READER,
        "Stack parameters read; markers only.",
        _MARKERS,
    ),
    ("ec2_instance_credential_markers", "ec2", "DescribeInstances"): (
        _READER,
        "Instance IDs for navigation; markers only.",
        _MARKERS,
    ),
    ("ec2_instance_credential_markers", "ec2", "DescribeInstanceAttribute"): (
        _READER,
        "Instance user data read; markers only.",
        _MARKERS,
    ),
    ("ec2_template_credential_markers", "ec2", "DescribeLaunchTemplates"): (
        _READER,
        "Template IDs for navigation; markers only.",
        _MARKERS,
    ),
    ("ec2_template_credential_markers", "ec2", "DescribeLaunchTemplateVersions"): (
        _READER,
        "Version user data read; markers only.",
        _MARKERS,
    ),
    ("ec2", "ec2", "DescribeLaunchTemplates"): (
        "drystone.collect.aws.ec2:_TemplateArchive",
        "Template IDs and selected fields only.",
        (
            "tests/collect/aws/test_ec2_metadata.py",
            "test_template_capture_projects_metadata_and_version_selectors",
        ),
    ),
    ("ec2", "ec2", "DescribeLaunchTemplateVersions"): (
        "drystone.collect.aws.ec2:_TemplateArchive",
        "Version selectors and selected metadata only.",
        (
            "tests/collect/aws/test_ec2_metadata.py",
            "test_template_capture_projects_metadata_and_version_selectors",
        ),
    ),
    ("ec2-images", "ec2", "DescribeImages"): (
        "drystone.collect.aws.ec2_images:_ImageArchive",
        "Closed image projection only.",
        (
            "tests/collect/aws/test_ec2_images.py",
            "test_linked_image_collection_projects_every_page_or_invalidates_region",
        ),
    ),
    ("inventory", "ec2", "DescribeInstances"): (
        "drystone.collect.aws.inventory:_WorkloadArchive",
        "Selected instance identity and security fields only.",
        (
            "tests/collect/aws/test_inventory.py",
            "test_inventory_workload_raw_archives_exclude_unlisted_response_fields",
        ),
    ),
    ("security-services", "inspector2", "ListCoverage"): (
        "drystone.collect.aws.inspector_coverage:_CoverageArchive",
        "Coverage counts only.",
        (
            "tests/collect/aws/test_raw_archive_adapters.py",
            "test_inspector_coverage_raw_archive_keeps_only_counts",
        ),
    ),
    ("security-services", "inspector2", "ListFindings"): (
        "drystone.collect.aws.inspector_findings:_FindingsArchive",
        "Closed finding rows only.",
        (
            "tests/collect/aws/test_inspector_findings.py",
            "test_inspector_findings_snapshot_retains_only_closed_fields",
        ),
    ),
}

# Do not treat these as approvals. Entries here would need a closed projection before these
# AWS bodies can safely reach the stock recorder. Batch 3 moved the last routes to
# REQUIRED_PROJECTIONS, so this table is empty. Routes that are not projected must be listed here.
KNOWN_GAPS: dict[tuple[str, str, str], str] = {}
