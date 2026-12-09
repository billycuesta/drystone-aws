"""IAM action pattern matching with case-insensitive AWS action semantics."""

from __future__ import annotations

from drystone.facts.iam.iam_glob import iam_glob_match


def action_matches(pattern: str, action: str) -> bool:
    """Match one IAM action against a glob pattern without crossing services.

    Service and action names are case-insensitive. A glob in the service
    component (including ``*:*``) may match service names, but an action glob
    such as ``iam:Get*`` is always restricted to the IAM service component.
    """
    if not isinstance(pattern, str) or not isinstance(action, str):
        return False
    pattern = pattern.strip().casefold()
    action = action.strip().casefold()
    if pattern == "*":
        return bool(action) and ":" in action
    if ":" not in pattern or ":" not in action:
        return False
    pattern_service, pattern_name = pattern.split(":", 1)
    action_service, action_name = action.split(":", 1)
    return iam_glob_match(pattern_service, action_service) and iam_glob_match(
        pattern_name, action_name
    )
