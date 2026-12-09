"""Shared applicability rule for Secrets Manager secret checks.

Service-managed secrets (``OwningService``) and secrets pending deletion
(``DeletedDate``) are not applicable to secret hygiene checks: they produce no
result (N/A). The two resource-policy checks deliberately do NOT use this rule,
because a public or foreign grant on such a secret is still an exposure.
"""

from collections.abc import Mapping

EXCLUSION_NOTE = (
    "Service-managed (OwningService) and pending-deletion (DeletedDate) secrets produce no result."
)


def is_excluded(secret: Mapping, details: object = None) -> bool:
    """True when the inventory entry or its collected DescribeSecret data marks exclusion."""
    if secret.get("DeletedDate") or secret.get("OwningService"):
        return True
    record = details.get(secret.get("ARN")) if isinstance(details, Mapping) else None
    if isinstance(record, Mapping) and record.get("Status") == "collected":
        data = record.get("Data")
        if isinstance(data, Mapping):
            return bool(data.get("DeletedDate") or data.get("OwningService"))
    return False
