"""Review declared security-control permissions in saved IAM identity policies."""

from collections.abc import Collection, Mapping

from drystone.core.evidence import EvidenceEntry
from drystone.facts.iam.privilege_change import review_assigned_allows
from drystone.facts.iam.statement_index import (
    index_statements,
    matches_actions,
    statement_classifier,
)

FACT = "drystone.facts.iam.security_control_permissions:security_control_permissions"
_SCOPE = (
    "Saved IAM user and role identity policies assigned directly or through groups. "
    "Role trust is configuration context only (see 5.5). A security-control change signal "
    "is a declared Allow matching the review vocabulary, not proof of effective access or intent. "
    "A statement may match more than one control family; signals are not linked to "
    "observed controls. Coverage describes grant review. Separate 5.8 observations show the "
    "saved boundary for each identity with a signal and the account-level SCP context once. "
    "Limit statements are shown as declared: Deny is scoped to its selectors and conditions; "
    "Allow in a limit policy is not a grant. Effective scope remains unconfirmed. "
    "Overlap, conditions, and effective permissions are not evaluated."
)
# A bounded review vocabulary; do not expand exclusions or evaluate requests.
_ACTIONS_BY_FAMILY = {
    "logging": (
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors",
        "cloudtrail:PutInsightSelectors",
        "logs:DeleteLogGroup",
        "logs:DeleteLogStream",
        "logs:PutRetentionPolicy",
        "logs:DeleteRetentionPolicy",
        "logs:DisassociateKmsKey",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketVersioning",
        "s3:PutLifecycleConfiguration",
        "s3:PutObjectLockConfiguration",
        "s3:BypassGovernanceRetention",
        "kms:DisableKey",
        "kms:ScheduleKeyDeletion",
        "kms:PutKeyPolicy",
    ),
    "detection and configuration": (
        "guardduty:DeleteDetector",
        "guardduty:UpdateDetector",
        "guardduty:DisassociateFromMasterAccount",
        "guardduty:CreateFilter",
        "guardduty:UpdateFilter",
        "securityhub:DisableSecurityHub",
        "securityhub:BatchDisableStandards",
        "securityhub:UpdateStandardsControl",
        "securityhub:DisassociateFromMasterAccount",
        "config:StopConfigurationRecorder",
        "config:DeleteConfigurationRecorder",
        "config:DeleteDeliveryChannel",
        "config:PutConfigurationRecorder",
        "cloudwatch:DeleteAlarms",
        "cloudwatch:DisableAlarmActions",
        "cloudwatch:PutMetricAlarm",
        "logs:DeleteMetricFilter",
    ),
    "network": (
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupIngress",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifySecurityGroupRules",
        "ec2:CreateNetworkAclEntry",
        "ec2:ReplaceNetworkAclEntry",
        "ec2:DeleteNetworkAclEntry",
        "ec2:ReplaceNetworkAclAssociation",
        "ec2:CreateRoute",
        "ec2:ReplaceRoute",
        "ec2:DeleteRoute",
        "ec2:ReplaceRouteTableAssociation",
        "ec2:AttachInternetGateway",
        "ec2:CreateVpcPeeringConnection",
        "ec2:AcceptVpcPeeringConnection",
        "ec2:DeleteFlowLogs",
    ),
}


def control_families(patterns):
    """Return the review families matched by the supplied action patterns."""
    return [
        family
        for family, actions in _ACTIONS_BY_FAMILY.items()
        if matches_actions(patterns, actions)
    ]


def security_control_permissions(
    entries: Mapping[str, EvidenceEntry],
    *,
    account_id: str | None = None,
    unverified_sources: Collection[str] = (),
) -> dict:
    """Index saved signal statements once and group assignment references by control family."""
    fact = review_assigned_allows(
        entries,
        account_id=account_id,
        unverified_sources=unverified_sources,
        classify_actions=statement_classifier(_ACTIONS_BY_FAMILY),
        observed_label="security-control change signal observed",
        scope=_SCOPE,
    )
    fact["matching_statements"] = index_statements(fact["assignments"])
    return fact
