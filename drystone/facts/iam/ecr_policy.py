"""Shared principal-aware resource-policy helpers for ECR and Secrets Manager."""

from collections.abc import Mapping
from enum import Enum
from typing import Any

from drystone.facts.iam.conditions import (
    concrete_condition_operator_gap,
    concrete_condition_restriction_gap,
)
from drystone.facts.iam.decision import Decision, DecisionStatus
from drystone.facts.iam.policy import parse_policy

# Only aws:PrincipalOrgID can restrict who reaches an ECR repository policy.
# sts:ExternalId is an AssumeRole condition: ECR requests never carry it, so it
# says nothing about the caller and is not an identity restriction here.
ORG_ID_KEY = "aws:principalorgid"

_PRINCIPAL_TYPES = {
    name.casefold(): name for name in ("AWS", "Service", "Federated", "CanonicalUser")
}


def parse_resource_policy(document: dict[str, Any] | str) -> dict[str, Any]:
    """Normalize principal type keys for all resource-policy checks."""
    policy = parse_policy(document)
    for statement in policy["Statement"]:
        for field in ("Principal", "NotPrincipal"):
            selector = statement.get(field)
            if not isinstance(selector, Mapping):
                continue
            merged: dict[str, list[str]] = {}
            for kind, values in selector.items():
                merged.setdefault(_PRINCIPAL_TYPES.get(kind.casefold(), kind), []).extend(values)
            statement[field] = merged
    return policy


def parse_ecr_policy(document: dict[str, Any] | str) -> dict[str, Any]:
    """Backward-compatible ECR entry point for the shared resource-policy parser."""
    return parse_resource_policy(document)


# Source: AWS Service Authorization Reference, "Actions defined by Amazon Elastic
# Container Registry":
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerregistry.html
# Keep the full action vocabulary in one place so prefix wildcards always hit a probe.
_ECR_ACTION_NAMES = """
    BatchCheckLayerAvailability BatchDeleteImage BatchGetImage
    BatchGetRepositoryScanningConfiguration BatchImportUpstreamImage CompleteLayerUpload
    CreatePullThroughCacheRule CreateRepository CreateRepositoryCreationTemplate
    DeleteLifecyclePolicy DeletePullThroughCacheRule DeleteRegistryPolicy DeleteRepository
    DeleteRepositoryCreationTemplate DeleteRepositoryPolicy DeleteSigningConfiguration
    DeregisterPullTimeUpdateExclusion DescribeImageReplicationStatus
    DescribeImageScanFindings DescribeImageSigningStatus DescribeImages
    DescribePullThroughCacheRules DescribeRegistry DescribeReplicationBackfillResults
    DescribeRepositories DescribeRepositoryCreationTemplates GetAccountSetting
    GetAuthorizationToken GetDownloadUrlForLayer GetImageCopyStatus GetLifecyclePolicy
    GetLifecyclePolicyPreview GetRegistryPolicy GetRegistryScanningConfiguration
    GetRepositoryPolicy GetSigningConfiguration InitiateLayerUpload ListImageReferrers
    ListImages ListPullTimeUpdateExclusions ListReplicationBackfills ListTagsForResource
    PutAccountSetting PutImage PutImageScanningConfiguration PutImageTagMutability
    PutLifecyclePolicy PutRegistryPolicy PutRegistryScanningConfiguration
    PutReplicationConfiguration PutSigningConfiguration RegisterPullTimeUpdateExclusion
    ReplicateImage ReplicateImageDelete SetRepositoryPolicy StartImageScan
    StartLifecyclePolicyPreview StartReplicationBackfill StopReplicationBackfill TagResource
    UntagResource UpdateImageStorageClass UpdatePullThroughCacheRule
    UpdateRepositoryCreationTemplate UploadLayerPart ValidatePullThroughCacheRule
""".split()

ECR_ACTION_PROBES = tuple(f"ecr:{name}" for name in _ECR_ACTION_NAMES)

# Derive mutation probes from the complete action list so action wildcards cover every mutation.
_MUTATING_PREFIXES = (
    "BatchDelete",
    "BatchImport",
    "Complete",
    "Create",
    "Delete",
    "Initiate",
    "Put",
    "Replicate",
    "Register",
    "Deregister",
    "Set",
    "Start",
    "Stop",
    "Tag",
    "Untag",
    "Update",
    "Upload",
)
ECR_MUTATING_ACTIONS = frozenset(
    action
    for action in ECR_ACTION_PROBES
    if action.removeprefix("ecr:").startswith(_MUTATING_PREFIXES)
)


class IdentityRestriction(Enum):
    """How an ALLOW decision's condition gates bound the principals that can use it."""

    VERIFIED = "verified"  # every gate is the scanned account's own organization
    UNRESTRICTED = "unrestricted"  # no gate, or an organization that does not bound the grant
    UNVERIFIED = "unverified"  # gates the evaluator cannot prove restrictive
    ORG_UNKNOWN = "org_unknown"  # organization gate, but the own organization is not known


def classify_identity_restriction(
    decision: Decision,
    *,
    wildcard_principal: bool,
    own_org_id: str | None,
    external_id_is_inert: bool = False,
) -> IdentityRestriction:
    """Classify the identity restriction of an ALLOW decision for an ECR repository policy.

    ``aws:PrincipalOrgID`` restricts a wildcard principal only when every value
    is the scanned account's own organization. Another organization's members
    can still pull, so that grant stays unrestricted. For a named account, an
    own-organization condition is ambiguous because the account may be a sister
    account; a foreign or unknown organization remains unrestricted.
    """
    if decision.status is not DecisionStatus.ALLOW:
        return IdentityRestriction.UNVERIFIED
    if not decision.gated_by:
        return IdentityRestriction.UNRESTRICTED
    org_values: list[str] = []
    for operator, key, value in decision.gated_by:
        if external_id_is_inert and key.casefold() == "sts:externalid":
            continue
        if (
            operator == "Bool"
            and key.casefold() == "aws:securetransport"
            and (value is True or isinstance(value, str) and value.casefold() == "true")
        ):
            # A TLS-capable requester can choose this channel; it does not bound identity.
            continue
        if key.casefold() != ORG_ID_KEY:
            return IdentityRestriction.UNVERIFIED
        if concrete_condition_operator_gap(operator, key) is not None:
            return IdentityRestriction.UNVERIFIED
        values = value if isinstance(value, (list, tuple, set, frozenset)) else (value,)
        if not values or any(
            not isinstance(item, str) or concrete_condition_restriction_gap(key, item) is not None
            for item in values
        ):
            return IdentityRestriction.UNVERIFIED
        org_values.extend(values)
    if not org_values:
        # Only request-channel or inert gates remain: nothing restricts identity.
        return IdentityRestriction.UNRESTRICTED
    if not wildcard_principal:
        if own_org_id and all(item == own_org_id for item in org_values):
            return IdentityRestriction.UNVERIFIED
        return IdentityRestriction.UNRESTRICTED
    if not own_org_id:
        return IdentityRestriction.ORG_UNKNOWN
    if all(item == own_org_id for item in org_values):
        return IdentityRestriction.VERIFIED
    return IdentityRestriction.UNRESTRICTED


def has_verified_identity_restriction(
    decision: Decision, *, own_org_id: str | None = None, wildcard_principal: bool = True
) -> bool:
    """Whether evaluator gates concretely restrict a caller to the own organization."""
    return (
        classify_identity_restriction(
            decision, wildcard_principal=wildcard_principal, own_org_id=own_org_id
        )
        is IdentityRestriction.VERIFIED
    )
