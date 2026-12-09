"""Helpers for indexing IAM managed-policy documents from snapshots."""

from collections.abc import Mapping
from typing import Any

AWS_MANAGED_MARKER = ":iam::aws:policy/"


def default_document(policy: Mapping[str, Any]) -> Any:
    """Return the default policy version document, or None when unavailable."""
    versions = policy.get("PolicyVersionList", ())
    if not isinstance(versions, (list, tuple)):
        raise TypeError("PolicyVersionList must be a list")
    default_id = policy.get("DefaultVersionId")
    for version in versions:
        if not isinstance(version, Mapping):
            raise TypeError("PolicyVersionList items must be objects")
        if version.get("IsDefaultVersion") is True or version.get("VersionId") == default_id:
            return version.get("Document")
    return None


def index_policy_documents(
    authorization: Mapping[str, Any], managed: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Index collected AWS-managed and customer-managed policy documents by ARN."""
    if not isinstance(managed, (list, tuple)):
        raise TypeError("iam/managed_policy_documents must be a list")
    managed_docs = {
        item["Arn"]: item.get("Document")
        for item in managed
        if isinstance(item, Mapping) and isinstance(item.get("Arn"), str)
    }
    policies = authorization.get("Policies")
    if not isinstance(policies, (list, tuple)):
        raise TypeError("iam/authorization_details must contain Policies")
    local_docs = {
        policy["Arn"]: default_document(policy)
        for policy in policies
        if isinstance(policy, Mapping) and isinstance(policy.get("Arn"), str)
    }
    return managed_docs, local_docs
