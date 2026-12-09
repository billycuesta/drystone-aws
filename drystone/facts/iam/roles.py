"""Shared helpers for IAM role checks."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from drystone.facts.iam.admin import is_full_admin
from drystone.facts.iam.decision import DecisionStatus

AWS_MANAGED_MARKER = ":iam::aws:policy/"


def role_identity(role: Any, index: int) -> str:
    """A resource id that stays unique when GAAD gives no name, no ARN, or no object."""
    if isinstance(role, Mapping):
        name = role.get("RoleName")
        if isinstance(name, str) and name:
            return name
        arn = role.get("Arn")
        if isinstance(arn, str) and arn:
            return arn
    return f"unidentified-role-{index}"


def boundary_allows_admin(
    role: Mapping[str, Any], managed_docs: Mapping[str, Any], local_docs: Mapping[str, Any]
) -> tuple[bool | None, str | None]:
    """Return whether a role's permissions boundary still allows full admin."""
    boundary = role.get("PermissionsBoundary")
    if boundary in (None, {}):
        return True, None
    if not isinstance(boundary, Mapping) or not isinstance(
        boundary.get("PermissionsBoundaryArn"), str
    ):
        raise TypeError("PermissionsBoundary must contain PermissionsBoundaryArn")
    arn = boundary["PermissionsBoundaryArn"]
    document = managed_docs.get(arn) if AWS_MANAGED_MARKER in arn else local_docs.get(arn)
    if document is None:
        return None, f"permissions boundary document is missing for {arn}"
    report = is_full_admin([document])
    if report.status is DecisionStatus.UNKNOWN:
        return None, report.reason
    return report.status is DecisionStatus.ALLOW, None
