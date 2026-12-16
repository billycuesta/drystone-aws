"""AWS collectors producing Drystone evidence snapshots."""

from collections.abc import Iterator

from drystone.collect.aws.access_point_sharing import AccessPointSharingCollector
from drystone.collect.aws.accessanalyzer import AccessAnalyzerCollector
from drystone.collect.aws.accessanalyzer_findings import AccessAnalyzerFindingsCollector
from drystone.collect.aws.api_exposure import ApiExposureCollector
from drystone.collect.aws.backup_store_settings import BackupStoreSettingsCollector
from drystone.collect.aws.bucket_replication import BucketReplicationCollector
from drystone.collect.aws.certificates import CertificatesCollector, CloudFrontCertificatesCollector
from drystone.collect.aws.cloudtrail import CloudTrailCollector, TrailPropertiesCollector
from drystone.collect.aws.cloudwatch import CloudWatchCollector
from drystone.collect.aws.credential_markers import (
    WorkloadCredentialMarkersCollector,
    workload_credential_collectors,
)
from drystone.collect.aws.deployment_chain import DeploymentChainCollector
from drystone.collect.aws.detection_findings import DetectionFindingsCollector
from drystone.collect.aws.direct_connect import (
    DirectConnectCollector,
    DirectConnectGatewaysCollector,
)
from drystone.collect.aws.directory_event_topics import DirectoryEventTopicsCollector
from drystone.collect.aws.dynamodb import TableResourcePoliciesCollector
from drystone.collect.aws.ebs_store_settings import EbsStoreSettingsCollector
from drystone.collect.aws.ec2 import Ec2Collector
from drystone.collect.aws.ec2_images import Ec2ImagesCollector
from drystone.collect.aws.ecr import EcrCollector
from drystone.collect.aws.ecs import EcsCollector
from drystone.collect.aws.edge import GlobalEdgeCollector, RegionalEdgeCollector
from drystone.collect.aws.efs_store_settings import EfsStoreSettingsCollector
from drystone.collect.aws.eks_clusters import EksClustersCollector
from drystone.collect.aws.events import EventRulesCollector
from drystone.collect.aws.iam import IamCollector
from drystone.collect.aws.identity_center import IdentityCenterCollector
from drystone.collect.aws.instance_access import InstanceAccessCollector
from drystone.collect.aws.inventory import (
    EnabledRegionsCollector,
    GlobalInventoryCollector,
    InventoryRegionsUnavailableError,
    RegionalInventoryCollector,
    collect_inventory,
    inventory_collectors,
)
from drystone.collect.aws.kms import KmsCollector
from drystone.collect.aws.kms_aliases import KmsAliasesCollector
from drystone.collect.aws.load_balancers import LoadBalancersCollector
from drystone.collect.aws.log_retention import LogRetentionCollector
from drystone.collect.aws.log_sources import (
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
from drystone.collect.aws.macie import MacieDiscoveryCollector
from drystone.collect.aws.managed_exposure import ManagedExposureCollector
from drystone.collect.aws.network_connections import NetworkConnectionsCollector
from drystone.collect.aws.network_firewall import NetworkFirewallCollector
from drystone.collect.aws.network_path_evidence import NetworkPathEvidenceCollector
from drystone.collect.aws.network_topology import NetworkTopologyCollector
from drystone.collect.aws.organizations import OrganizationsCollector
from drystone.collect.aws.public_storage import (
    BackupSharingCollector,
    S3AccessPointsCollector,
    S3PublicAccessCollector,
)
from drystone.collect.aws.rds import RdsIamAuthenticationCollector
from drystone.collect.aws.rds_event_subscriptions import RdsEventSubscriptionsCollector
from drystone.collect.aws.rds_store_settings import RdsStoreSettingsCollector
from drystone.collect.aws.route53_dns_firewall import Route53DnsFirewallCollector
from drystone.collect.aws.route53_records import Route53RecordsCollector
from drystone.collect.aws.s3 import BucketPoliciesCollector, TrailBucketDestinationsCollector
from drystone.collect.aws.secretsmanager import SecretsManagerCollector
from drystone.collect.aws.security_services import SecurityServicesCollector
from drystone.collect.aws.ssm import ParameterMetadataCollector
from drystone.collect.aws.ssm_credential_markers import ParameterCredentialMarkersCollector
from drystone.collect.aws.ssm_patch_states import SsmPatchStatesCollector
from drystone.collect.aws.store_settings import (
    BucketSettingsCollector,
    QueueSettingsCollector,
    TableSettingsCollector,
    TopicSettingsCollector,
)
from drystone.collect.aws.topic_subscriptions import TopicSubscriptionsCollector
from drystone.collect.base import Collector

__all__ = [
    "AccessAnalyzerCollector",
    "AccessAnalyzerFindingsCollector",
    "ApiExposureCollector",
    "CertificatesCollector",
    "CloudFrontCertificatesCollector",
    "GlobalEdgeCollector",
    "RegionalEdgeCollector",
    "CloudTrailCollector",
    "CloudWatchCollector",
    "Ec2Collector",
    "Ec2ImagesCollector",
    "EcrCollector",
    "EcsCollector",
    "EksClustersCollector",
    "IamCollector",
    "IdentityCenterCollector",
    "EnabledRegionsCollector",
    "InventoryRegionsUnavailableError",
    "GlobalInventoryCollector",
    "RegionalInventoryCollector",
    "collect_inventory",
    "inventory_collectors",
    "KmsCollector",
    "DirectConnectCollector",
    "DirectConnectGatewaysCollector",
    "NetworkConnectionsCollector",
    "LoadBalancersCollector",
    "ManagedExposureCollector",
    "NetworkFirewallCollector",
    "Route53DnsFirewallCollector",
    "Route53RecordsCollector",
    "NetworkPathEvidenceCollector",
    "NetworkTopologyCollector",
    "OrganizationsCollector",
    "SecretsManagerCollector",
    "SecurityServicesCollector",
    "TrailBucketDestinationsCollector",
    "BucketPoliciesCollector",
    "S3PublicAccessCollector",
    "S3AccessPointsCollector",
    "BackupSharingCollector",
    "ParameterMetadataCollector",
    "TableResourcePoliciesCollector",
    "RdsIamAuthenticationCollector",
    "DeploymentChainCollector",
    "InstanceAccessCollector",
    "BucketSettingsCollector",
    "TableSettingsCollector",
    "QueueSettingsCollector",
    "TopicSettingsCollector",
    "RdsStoreSettingsCollector",
    "EbsStoreSettingsCollector",
    "EfsStoreSettingsCollector",
    "BackupStoreSettingsCollector",
    "KmsAliasesCollector",
    "BucketReplicationCollector",
    "AccessPointSharingCollector",
    "default_collectors",
    "WorkloadCredentialMarkersCollector",
    "ParameterCredentialMarkersCollector",
    "LogRetentionCollector",
    "MacieDiscoveryCollector",
    "TrailPropertiesCollector",
    "TopicSubscriptionsCollector",
    "RdsEventSubscriptionsCollector",
    "EventRulesCollector",
    "DirectoryEventTopicsCollector",
    "DetectionFindingsCollector",
    "ApiStageLoggingCollector",
    "BucketLoggingCollector",
    "CloudFrontLoggingCollector",
    "CloudFrontWafLoggingCollector",
    "ClassicLoadBalancerLoggingCollector",
    "FlowLogsCollector",
    "FunctionLoggingCollector",
    "LoadBalancerLoggingCollector",
    "WafLoggingCollector",
]


def default_collectors() -> Iterator[Collector]:
    """Fresh instances of every AWS collector for a snapshot run."""
    trail_buckets = TrailBucketDestinationsCollector()
    return iter(
        [
            IamCollector(),
            AccessAnalyzerCollector(),
            AccessAnalyzerFindingsCollector(),
            CloudTrailCollector(trail_buckets.observe_trails),
            trail_buckets,
            BucketPoliciesCollector(),
            S3PublicAccessCollector(),
            S3AccessPointsCollector(),
            BackupSharingCollector(),
            ApiExposureCollector(),
            GlobalEdgeCollector(),
            Route53RecordsCollector(),
            RegionalEdgeCollector(),
            CertificatesCollector(),
            CloudFrontCertificatesCollector(),
            ManagedExposureCollector(),
            CloudWatchCollector(),
            OrganizationsCollector(),
            IdentityCenterCollector(),
            KmsCollector(),
            Ec2Collector(),
            NetworkTopologyCollector(),
            NetworkPathEvidenceCollector(),
            NetworkConnectionsCollector(),
            LoadBalancersCollector(),
            NetworkFirewallCollector(),
            Route53DnsFirewallCollector(),
            DirectConnectCollector(),
            DirectConnectGatewaysCollector(),
            EcrCollector(),
            EcsCollector(),
            EksClustersCollector(),
            SecretsManagerCollector(),
            SecurityServicesCollector(),
            ParameterMetadataCollector(),
            TableResourcePoliciesCollector(),
            RdsIamAuthenticationCollector(),
            DeploymentChainCollector(),
            InstanceAccessCollector(),
            SsmPatchStatesCollector(),
            BucketSettingsCollector(),
            TableSettingsCollector(),
            QueueSettingsCollector(),
            TopicSettingsCollector(),
            RdsStoreSettingsCollector(),
            EbsStoreSettingsCollector(),
            EfsStoreSettingsCollector(),
            BackupStoreSettingsCollector(),
            KmsAliasesCollector(),
            *workload_credential_collectors(),
            ParameterCredentialMarkersCollector(),
            BucketReplicationCollector(),
            AccessPointSharingCollector(),
            LogRetentionCollector(),
            MacieDiscoveryCollector(),
            TrailPropertiesCollector(),
            TopicSubscriptionsCollector(),
            RdsEventSubscriptionsCollector(),
            EventRulesCollector(),
            DirectoryEventTopicsCollector(),
            DetectionFindingsCollector(),
            ApiStageLoggingCollector(),
            BucketLoggingCollector(),
            CloudFrontLoggingCollector(),
            CloudFrontWafLoggingCollector(),
            ClassicLoadBalancerLoggingCollector(),
            FlowLogsCollector(),
            FunctionLoggingCollector(),
            LoadBalancerLoggingCollector(),
            WafLoggingCollector(),
        ]
    )
