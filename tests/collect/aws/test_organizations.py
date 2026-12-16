"""Tests for the Organizations collector (effective SCPs for the audited account)."""

import json
import urllib.parse

from drystone.collect.aws import default_collectors
from drystone.collect.aws.organizations import OrganizationsCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME, stubbed_client

ACCOUNT = "123456789012"
OU_ID = "ou-abcd-ef12345678"
ROOT_ID = "r-abcd"

SCP_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Deny", "Action": "iam:CreateUser", "Resource": "*"}],
}


def ctx_with(client):
    class OneClient:
        def client(self, *args, **kwargs):
            return client

    return CollectionContext(
        session=OneClient(),
        account_id=ACCOUNT,
        regions=(),
        clock=lambda: FIXED_TIME,
    )


def enc(doc):
    return urllib.parse.quote(json.dumps(doc), safe="")


def stub_target(stub, target_id, policies):
    stub.add_response(
        "list_policies_for_target",
        {
            "Policies": [
                {
                    "Id": pid,
                    "Arn": f"arn:aws:organizations::o-abcd:policy/service_control_policy/{pid}",
                    "Name": f"scp-{pid}",
                    "Type": "SERVICE_CONTROL_POLICY",
                }
                for pid in policies
            ]
        },
        {"TargetId": target_id, "Filter": "SERVICE_CONTROL_POLICY"},
    )
    for pid in policies:
        stub.add_response(
            "describe_policy",
            {
                "Policy": {
                    "PolicySummary": {"Id": pid, "Arn": "arn:x", "Name": f"scp-{pid}"},
                    "Content": enc(SCP_DOC),
                }
            },
            {"PolicyId": pid},
        )


def stub_parents(stub, child_id, parents):
    stub.add_response("list_parents", {"Parents": parents}, {"ChildId": child_id})


def collect(client):
    return OrganizationsCollector()._effective_scps(ctx_with(client), client)


class TestDefaultRegistry:
    def test_default_collectors_cover_all_catalog_keys(self):
        from drystone.collect.aws import (
            AccessAnalyzerCollector,
            AccessAnalyzerFindingsCollector,
            AccessPointSharingCollector,
            ApiExposureCollector,
            ApiStageLoggingCollector,
            BackupSharingCollector,
            BackupStoreSettingsCollector,
            BucketLoggingCollector,
            BucketPoliciesCollector,
            BucketReplicationCollector,
            BucketSettingsCollector,
            CertificatesCollector,
            ClassicLoadBalancerLoggingCollector,
            CloudFrontCertificatesCollector,
            CloudFrontLoggingCollector,
            CloudFrontWafLoggingCollector,
            CloudTrailCollector,
            CloudWatchCollector,
            DeploymentChainCollector,
            DetectionFindingsCollector,
            DirectConnectCollector,
            DirectConnectGatewaysCollector,
            DirectoryEventTopicsCollector,
            EbsStoreSettingsCollector,
            Ec2Collector,
            EcrCollector,
            EcsCollector,
            EfsStoreSettingsCollector,
            EksClustersCollector,
            EventRulesCollector,
            FlowLogsCollector,
            FunctionLoggingCollector,
            GlobalEdgeCollector,
            IamCollector,
            IdentityCenterCollector,
            InstanceAccessCollector,
            KmsAliasesCollector,
            KmsCollector,
            LoadBalancerLoggingCollector,
            LoadBalancersCollector,
            LogRetentionCollector,
            MacieDiscoveryCollector,
            ManagedExposureCollector,
            NetworkConnectionsCollector,
            NetworkFirewallCollector,
            NetworkPathEvidenceCollector,
            NetworkTopologyCollector,
            OrganizationsCollector,
            ParameterCredentialMarkersCollector,
            ParameterMetadataCollector,
            QueueSettingsCollector,
            RdsEventSubscriptionsCollector,
            RdsIamAuthenticationCollector,
            RdsStoreSettingsCollector,
            RegionalEdgeCollector,
            Route53DnsFirewallCollector,
            Route53RecordsCollector,
            S3AccessPointsCollector,
            S3PublicAccessCollector,
            SecretsManagerCollector,
            SecurityServicesCollector,
            SsmPatchStatesCollector,
            TableResourcePoliciesCollector,
            TableSettingsCollector,
            TopicSettingsCollector,
            TopicSubscriptionsCollector,
            TrailBucketDestinationsCollector,
            TrailPropertiesCollector,
            WafLoggingCollector,
            WorkloadCredentialMarkersCollector,
        )

        collectors = list(default_collectors())
        assert [type(c) for c in collectors] == [
            IamCollector,
            AccessAnalyzerCollector,
            AccessAnalyzerFindingsCollector,
            CloudTrailCollector,
            TrailBucketDestinationsCollector,
            BucketPoliciesCollector,
            S3PublicAccessCollector,
            S3AccessPointsCollector,
            BackupSharingCollector,
            ApiExposureCollector,
            GlobalEdgeCollector,
            Route53RecordsCollector,
            RegionalEdgeCollector,
            CertificatesCollector,
            CloudFrontCertificatesCollector,
            ManagedExposureCollector,
            CloudWatchCollector,
            OrganizationsCollector,
            IdentityCenterCollector,
            KmsCollector,
            Ec2Collector,
            NetworkTopologyCollector,
            NetworkPathEvidenceCollector,
            NetworkConnectionsCollector,
            LoadBalancersCollector,
            NetworkFirewallCollector,
            Route53DnsFirewallCollector,
            DirectConnectCollector,
            DirectConnectGatewaysCollector,
            EcrCollector,
            EcsCollector,
            EksClustersCollector,
            SecretsManagerCollector,
            SecurityServicesCollector,
            ParameterMetadataCollector,
            TableResourcePoliciesCollector,
            RdsIamAuthenticationCollector,
            DeploymentChainCollector,
            InstanceAccessCollector,
            SsmPatchStatesCollector,
            BucketSettingsCollector,
            TableSettingsCollector,
            QueueSettingsCollector,
            TopicSettingsCollector,
            RdsStoreSettingsCollector,
            EbsStoreSettingsCollector,
            EfsStoreSettingsCollector,
            BackupStoreSettingsCollector,
            KmsAliasesCollector,
            *[WorkloadCredentialMarkersCollector] * 7,
            ParameterCredentialMarkersCollector,
            BucketReplicationCollector,
            AccessPointSharingCollector,
            LogRetentionCollector,
            MacieDiscoveryCollector,
            TrailPropertiesCollector,
            TopicSubscriptionsCollector,
            RdsEventSubscriptionsCollector,
            EventRulesCollector,
            DirectoryEventTopicsCollector,
            DetectionFindingsCollector,
            ApiStageLoggingCollector,
            BucketLoggingCollector,
            CloudFrontLoggingCollector,
            CloudFrontWafLoggingCollector,
            ClassicLoadBalancerLoggingCollector,
            FlowLogsCollector,
            FunctionLoggingCollector,
            LoadBalancerLoggingCollector,
            WafLoggingCollector,
        ]
        keys = {key for c in default_collectors() for key in c.produces}
        assert keys == {
            "iam/authorization_details",
            "iam/credential_report",
            "iam/password_policy",
            "iam/account_summary",
            "iam/organizations_features",
            "iam/managed_policy_documents",
            "iam/identity_providers",
            "iam/access_key_last_used",
            "iam/mfa_devices",
            "iam/roles",
            "accessanalyzer/analyzers",
            "accessanalyzer/findings",
            "cloudtrail/management_event_coverage",
            "cloudtrail/trail_log_groups",
            "s3/trail_destinations",
            "s3/bucket_policies",
            "s3/account_public_access_block",
            "s3/bucket_public_access",
            "s3/access_points",
            "ec2/snapshot_sharing",
            "ec2/image_sharing",
            "rds/snapshot_sharing",
            "rds/cluster_snapshot_sharing",
            "apigateway/rest_api_access",
            "apigatewayv2/api_access",
            "lambda/function_urls",
            "appsync/graphql_api_access",
            "cloudfront/distributions",
            "route53/hosted_zones",
            "acm/certificates",
            "acm/cloudfront_region_certificates",
            "wafv2/cloudfront_web_acls",
            "wafv2/regional_web_acls",
            "apigateway/domain_names",
            "apigatewayv2/domain_names",
            "apigateway/stages",
            "apigatewayv2/stages",
            "rds/instance_exposure",
            "eks/endpoint_access",
            "cloudwatch/metric_filters",
            "cloudwatch/metric_alarms",
            "organizations/effective_scps",
            "organizations/organization",
            "sso/instances",
            "kms/keys",
            "kms/key_rotation_status",
            "kms/key_policies",
            "kms/grants",
            "ec2/launch_templates",
            "ec2/vpcs",
            "ec2/subnets",
            "ec2/route_tables",
            "ec2/internet_gateways",
            "ec2/egress_only_internet_gateways",
            "ec2/nat_gateways",
            "ec2/vpc_peering_connections",
            "ec2/transit_gateways",
            "ec2/transit_gateway_vpc_attachments",
            "ec2/vpn_gateways",
            "ec2/vpn_connections",
            "ec2/customer_gateways",
            "ec2/vpc_endpoints",
            "ec2/transit_gateway_attachments",
            "ec2/transit_gateway_route_tables",
            "ec2/vpc_endpoint_service_configurations",
            "elbv2/endpoint_service_load_balancers",
            "elbv2/load_balancers",
            "elb/load_balancers",
            "directconnect/connections",
            "directconnect/virtual_interfaces",
            "directconnect/gateways",
            "network-firewall/firewalls",
            "route53resolver/firewall_rule_group_associations",
            "ec2/security_group_rules",
            "ec2/managed_prefix_lists",
            "ec2/network_acls",
            "ec2/network_interfaces",
            "lambda/network_configurations",
            "ecr/repositories",
            "ecr/repository_policies",
            "ecr/lifecycle_policies",
            "ecr/registry_scanning_configuration",
            "ecr/images",
            "ecr/image_scan_findings",
            "ecs/tasks",
            "ecs/task_definitions",
            "eks/clusters",
            "codepipeline/pipelines",
            "codebuild/projects",
            "secretsmanager/secrets",
            "secretsmanager/secret_details",
            "secretsmanager/resource_policies",
            "guardduty/detectors",
            "securityhub/hub",
            "config/recorders",
            "inspector2/account_status",
            "inspector2/coverage",
            "inspector2/findings",
            "macie2/session",
            "ssm/parameters",
            "dynamodb/resource_policies",
            "rds/instance_iam_authentication",
            "rds/cluster_iam_authentication",
            "ssm/managed_instances",
            "ssm/instance_patch_states",
            "ec2/key_pairs",
            "s3/bucket_settings",
            "dynamodb/table_settings",
            "sqs/queue_settings",
            "sns/topic_settings",
            "rds/instance_settings",
            "rds/cluster_settings",
            "rds/transit_parameters",
            "ec2/volume_settings",
            "ec2/volume_encryption_defaults",
            "efs/file_system_settings",
            "backup/plans",
            "backup/vaults",
            "backup/protected_resources",
            "kms/aliases",
            "lambda/credential_markers",
            "ec2/instance_credential_markers",
            "ec2/template_credential_markers",
            "ecs/credential_markers",
            "batch/credential_markers",
            "codebuild/credential_markers",
            "cloudformation/credential_markers",
            "ssm/credential_markers",
            "s3/bucket_replication",
            "s3/access_point_sharing",
            "logs/log_group_retention",
            "macie2/classification_jobs",
            "macie2/finding_statistics",
            "cloudtrail/trail_properties",
            "sns/topic_subscriptions",
            "rds/event_subscriptions",
            "events/rules",
            "ds/event_topics",
            "guardduty/finding_statistics",
            "securityhub/finding_summary",
            "config/rule_compliance",
            "config/delivery_channels",
            "config/aggregators",
            "ec2/flow_logs",
            "elbv2/load_balancer_logging",
            "elb/load_balancer_logging",
            "cloudfront/distribution_logging",
            "wafv2/regional_logging",
            "wafv2/cloudfront_logging",
            "apigateway/stage_logging",
            "s3/bucket_logging",
            "lambda/function_logging",
        }

    def test_default_collectors_are_fresh_instances(self):
        first, second = list(default_collectors()), list(default_collectors())
        assert [type(c) for c in first] == [type(c) for c in second]
        assert first[0] is not second[0]


class TestEffectiveScps:
    def test_walks_account_to_root_with_decoded_content(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_response(
            "describe_organization",
            {"Organization": {"Id": "o-abcd", "MasterAccountId": ACCOUNT}},
            {},
        )
        stub_target(stub, ACCOUNT, ["p-full1"])
        stub_parents(stub, ACCOUNT, [{"Id": OU_ID, "Type": "ORGANIZATIONAL_UNIT"}])
        stub_target(stub, OU_ID, ["p-ou2"])
        stub_parents(stub, OU_ID, [{"Id": ROOT_ID, "Type": "ROOT"}])
        stub_target(stub, ROOT_ID, [])

        entry = collect(client)
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        data = entry.data
        assert data["account_id"] == ACCOUNT
        chain = list(data["chain"])
        assert [c["TargetId"] for c in chain] == [ACCOUNT, OU_ID, ROOT_ID]
        assert [dict(c)["Type"] for c in chain] == ["ACCOUNT", "ORGANIZATIONAL_UNIT", "ROOT"]
        first_policy = dict(list(chain[0]["Policies"])[0])
        # Content is stored DECODED as a JSON object.
        from .test_iam import thaw

        assert thaw(first_policy["Content"]) == SCP_DOC
        assert first_policy["Id"] == "p-full1"

    def test_literal_percent_escapes_in_scp_content_are_preserved(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::bucket/%22%41",
                }
            ],
        }
        stub.add_response(
            "describe_organization",
            {"Organization": {"Id": "o-abcd", "MasterAccountId": ACCOUNT}},
            {},
        )
        stub.add_response(
            "list_policies_for_target",
            {
                "Policies": [
                    {
                        "Id": "p-literal",
                        "Arn": (
                            "arn:aws:organizations::o-abcd:policy/service_control_policy/p-literal"
                        ),
                        "Name": "scp-literal",
                        "Type": "SERVICE_CONTROL_POLICY",
                    }
                ]
            },
            {"TargetId": ACCOUNT, "Filter": "SERVICE_CONTROL_POLICY"},
        )
        stub.add_response(
            "describe_policy",
            {
                "Policy": {
                    "PolicySummary": {"Id": "p-literal", "Arn": "arn:x", "Name": "scp-literal"},
                    "Content": json.dumps(document),
                }
            },
            {"PolicyId": "p-literal"},
        )
        stub_parents(stub, ACCOUNT, [{"Id": ROOT_ID, "Type": "ROOT"}])
        stub_target(stub, ROOT_ID, [])

        entry = collect(client)

        assert entry.status is CollectionStatus.collected
        first_policy = dict(list(entry.data["chain"])[0]["Policies"][0])
        from .test_iam import thaw

        assert thaw(first_policy["Content"]) == document

    def test_not_in_use_is_collected_as_no_organization(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_client_error(
            "describe_organization",
            service_error_code="AWSOrganizationsNotInUseException",
            service_message="the account is not part of an organization",
            http_status_code=400,
        )
        entry = collect(client)
        assert entry.status is CollectionStatus.collected
        assert entry.data == {"account_id": ACCOUNT, "management_account_id": None, "chain": ()}

    def test_access_denied_for_member_accounts(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_client_error(
            "describe_organization",
            service_error_code="AccessDenied",
            service_message="member account",
            http_status_code=403,
        )
        entry = collect(client)
        assert entry.status is CollectionStatus.access_denied

    def test_mid_chain_failure_yields_no_partial_chain(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_response("describe_organization", {"Organization": {"Id": "o-abcd"}}, {})
        stub_target(stub, ACCOUNT, ["p-1"])
        stub_parents(stub, ACCOUNT, [{"Id": OU_ID, "Type": "ORGANIZATIONAL_UNIT"}])
        stub.add_client_error(
            "list_policies_for_target",
            service_error_code="AccessDenied",
            service_message="denied mid-chain",
            http_status_code=403,
        )
        entry = collect(client)
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None  # the already-built account entry is discarded


class TestManagementAccountRecorded:
    def test_management_account_id_comes_from_describe_organization(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_response(
            "describe_organization",
            {"Organization": {"Id": "o-abcd", "MasterAccountId": "999988887777"}},
            {},
        )
        stub_target(stub, ACCOUNT, [])
        stub_parents(stub, ACCOUNT, [{"Id": ROOT_ID, "Type": "ROOT"}])
        stub_target(stub, ROOT_ID, [])

        entry = collect(client)
        stub.assert_no_pending_responses()
        assert entry.data["management_account_id"] == "999988887777"

    def test_missing_management_account_is_recorded_as_unknown(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_response("describe_organization", {"Organization": {"Id": "o-abcd"}}, {})
        stub_target(stub, ACCOUNT, [])
        stub_parents(stub, ACCOUNT, [{"Id": ROOT_ID, "Type": "ROOT"}])
        stub_target(stub, ROOT_ID, [])

        entry = collect(client)
        assert entry.data["management_account_id"] is None


class TestOrganizationIdentity:
    def test_organization_id_comes_from_describe_organization(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_response(
            "describe_organization",
            {"Organization": {"Id": "o-abcd", "MasterAccountId": "999988887777"}},
            {},
        )

        entry = OrganizationsCollector()._organization(ctx_with(client), client)

        stub.assert_no_pending_responses()
        assert entry.key == "organizations/organization"
        assert entry.status is CollectionStatus.collected
        assert entry.data == {"organization_id": "o-abcd", "management_account_id": "999988887777"}
        assert entry.api_calls == ("organizations:DescribeOrganization",)

    def test_missing_organization_id_is_recorded_as_unknown(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_response("describe_organization", {"Organization": {}}, {})

        entry = OrganizationsCollector()._organization(ctx_with(client), client)

        assert entry.status is CollectionStatus.error
        assert entry.error_code == "MissingResultKey"

    def test_second_organization_call_failure_keeps_first_entry(self):
        from botocore.exceptions import EndpointConnectionError

        class EmptyPaginator:
            def paginate(self, **kwargs):
                return iter(())

        class FlakyClient:
            calls = 0

            def describe_organization(self):
                self.calls += 1
                if self.calls == 2:
                    raise EndpointConnectionError(endpoint_url="https://organizations.invalid")
                return {"Organization": {"Id": "o-abcd", "MasterAccountId": ACCOUNT}}

            def get_paginator(self, operation):
                return EmptyPaginator()

        entries = OrganizationsCollector().collect(ctx_with(FlakyClient()))
        assert entries[0].status is CollectionStatus.collected
        assert entries[1].status is CollectionStatus.error
        assert entries[1].error_code == "EndpointConnectionError"

    def test_first_organization_call_failure_keeps_second_entry(self):
        from botocore.exceptions import EndpointConnectionError

        class EmptyPaginator:
            def paginate(self, **kwargs):
                return iter(())

        class FlakyClient:
            calls = 0

            def describe_organization(self):
                self.calls += 1
                if self.calls == 1:
                    raise EndpointConnectionError(endpoint_url="https://organizations.invalid")
                return {"Organization": {"Id": "o-abcd", "MasterAccountId": ACCOUNT}}

            def get_paginator(self, operation):
                return EmptyPaginator()

        entries = OrganizationsCollector().collect(ctx_with(FlakyClient()))
        assert entries[0].status is CollectionStatus.error
        assert entries[1].status is CollectionStatus.collected
        assert entries[1].data["organization_id"] == "o-abcd"

    def test_not_in_use_is_collected_as_no_organization(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_client_error(
            "describe_organization",
            service_error_code="AWSOrganizationsNotInUseException",
            service_message="the account is not part of an organization",
            http_status_code=400,
        )

        entry = OrganizationsCollector()._organization(ctx_with(client), client)

        assert entry.status is CollectionStatus.collected
        assert entry.data == {"organization_id": None, "management_account_id": None}

    def test_access_denied_is_classified(self, session):
        client, stub = stubbed_client(session, "organizations", "global")
        stub.add_client_error(
            "describe_organization",
            service_error_code="AccessDenied",
            service_message="denied",
            http_status_code=403,
        )

        entry = OrganizationsCollector()._organization(ctx_with(client), client)

        assert entry.status is CollectionStatus.access_denied

    def test_collector_produces_both_organizations_keys(self):
        assert set(OrganizationsCollector.produces) == {
            "organizations/effective_scps",
            "organizations/organization",
        }
