"""Observe saved permission-administration declarations without assessing effective access."""

from collections.abc import Callable, Collection, Mapping

from drystone.core.evidence import EvidenceEntry
from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.administrative_permissions import (
    _assignment_statements,
    _compatible_policy_arn,
    _identity_context,
    _SavedDocuments,
)
from drystone.facts.iam.broad_permissions_fact import _axis, _plain_json
from drystone.facts.iam.permissions_limits import (
    ORG,
    SCPS,
    _chain_context,
    _org_context,
    permissions_limits,
)
from drystone.facts.iam.policy import PolicyError, parse_policy
from drystone.facts.iam.policy_assignments import AUTH, _entry_gap, policy_assignments

FACT = "drystone.facts.iam.privilege_change:privilege_change"
_SCOPE = (
    "Saved IAM user and role identity policies assigned directly or through groups. "
    "This review looks at managed policy, inline policy, attachment, group membership, and "
    "permissions boundary administration. Role trust is configuration context only (see 5.5). "
    "A privilege-change risk signal is a declared Allow, not a privileged identity "
    "classification or confirmed privilege escalation. Coverage describes grant review. "
    "Separate 5.8 observations show the saved boundary for each identity with a signal "
    "and the account-level SCP context once. Limit policy statements are shown as declared: "
    "Deny is scoped to its selectors and conditions; Allow in a limit policy is not a grant. "
    "Overlap, conditions, and effective permissions are not evaluated. Effective scope "
    "remains unconfirmed regardless of whether a limit is readable, not applicable, or unknown."
)
# A bounded review vocabulary, not a catalog of techniques or a request simulation.
_GOVERNANCE_ACTIONS = tuple(
    f"iam:{name}"
    for name in (
        "CreatePolicy",
        "DeletePolicy",
        "CreatePolicyVersion",
        "DeletePolicyVersion",
        "SetDefaultPolicyVersion",
        "AttachUserPolicy",
        "DetachUserPolicy",
        "AttachGroupPolicy",
        "DetachGroupPolicy",
        "AttachRolePolicy",
        "DetachRolePolicy",
        "PutUserPolicy",
        "DeleteUserPolicy",
        "PutGroupPolicy",
        "DeleteGroupPolicy",
        "PutRolePolicy",
        "DeleteRolePolicy",
        "AddUserToGroup",
        "RemoveUserFromGroup",
        "PutUserPermissionsBoundary",
        "DeleteUserPermissionsBoundary",
        "PutRolePermissionsBoundary",
        "DeleteRolePermissionsBoundary",
    )
)
_STATEMENT_FIELDS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}
_OBSERVED = "privilege-change risk signal observed"
_NOT_OBSERVED = "not observed in the reviewed evidence"


def _condition_is_shaped(condition):
    if not condition:
        return False
    for keys in condition.values():
        if not isinstance(keys, Mapping) or not keys:
            return False
        for value in keys.values():
            values = value if isinstance(value, (list, tuple)) else (value,)
            if not values or any(not isinstance(item, (str, bool, int, float)) for item in values):
                return False
    return True


def statement_scope(statement, number, policy_type, *, extra_fields=()):
    """Validate selectors and conditions of a parsed policy statement."""
    if statement.keys() - _STATEMENT_FIELDS - set(extra_fields):
        raise PolicyError(f"Unsupported {policy_type} statement fields.")
    actions, resources = (_axis(statement, field) for field in ("Action", "Resource"))
    condition = statement.get("Condition")
    if condition is not None and not _condition_is_shaped(condition):
        raise PolicyError("Malformed Condition; expected operators with context keys and values.")
    row = {
        "statement": number,
        "action_scope": {"field": actions["field"], "values": actions["values"]},
        "resource_scope": {"field": resources["field"], "values": resources["values"]},
    }
    if isinstance(sid := statement.get("Sid"), str) and sid:
        row["sid"] = sid
    if condition is not None:
        row["condition"] = _plain_json(condition)
    return row


def _signal(statement, number, classify_actions):
    scope = statement_scope(statement, number, "identity policy")
    if statement["Effect"] != "Allow":
        return None
    actions = scope["action_scope"]
    if actions["field"] == "NotAction":
        raise PolicyError("Unsupported Allow with NotAction; exclusions are not expanded.")
    match = classify_actions(actions["values"])
    return {**scope, **match} if match is not None else None


def _governance_signal(patterns):
    if any(
        action_matches(pattern, action) for pattern in patterns for action in _GOVERNANCE_ACTIONS
    ):
        return {}
    return None


def _review_assignment(row, documents, unverified_sources, classify_actions, observed_label):
    statements = _assignment_statements(row, documents, unverified_sources)
    signals, gaps = [], []
    for number, statement in enumerate(statements or (), 1):
        try:
            if signal := _signal(statement, number, classify_actions):
                signals.append(signal)
        except PolicyError as exc:
            gaps.append({"statement": number, "reason": str(exc)})
    return {
        **row,
        "observation": (
            observed_label
            if signals
            else "unknown"
            if statements is None or gaps
            else _NOT_OBSERVED
        ),
        "signals": signals,
        "statement_gaps": gaps,
    }


def _limit_statements(statements):
    declarations, gaps = [], []
    for number, statement in enumerate(statements, 1):
        try:
            scope = statement_scope(statement, number, "limit policy")
        except PolicyError as exc:
            gaps.append({"statement": number, "reason": str(exc)})
        else:
            declarations.append({**scope, "effect": statement["Effect"]})
    return {"statements": declarations, "statement_gaps": gaps}


def _boundary_context(boundary, documents, account_id):
    result = {**boundary, "coverage": "unknown"}
    if boundary["attachment"] == "not attached":
        return {**result, "coverage": "not needed"}
    if boundary["attachment"] == "unknown":
        return {**result, "reason": "Missing or malformed permissions boundary attachment."}
    entity = documents.entities[boundary["identity_kind"]][boundary["identity"]]
    attachment = entity["PermissionsBoundary"]
    boundary_type = attachment.get("PermissionsBoundaryType", "PermissionsBoundaryPolicy")
    if boundary_type != "PermissionsBoundaryPolicy":
        return {**result, "reason": "Unsupported permissions boundary type."}
    _, principal = _identity_context(boundary, account_id)
    arn, doc = boundary["policy_arn"], boundary["document"]
    if not _compatible_policy_arn(arn, principal):
        return {**result, "reason": "Boundary policy ARN conflicts with the identity ARN."}
    if doc["status"] != "readable":
        return result
    result.update(_limit_statements(documents.managed_statements(arn, doc["evidence_key"])))
    if not result["statement_gaps"]:
        result["coverage"] = "readable"
    elif result["statements"]:
        result["coverage"] = "partial"
    return result


def _scp_documents(chain):
    """Index raw bodies for rows accepted by 5.8, without conflating duplicate targets."""
    targets = {}
    for target in chain or ():
        if not isinstance(target, Mapping) or not isinstance(key := target.get("TargetId"), str):
            continue
        if key in targets:
            targets[key] = {}  # Ambiguous origin; do not cite a guessed body.
            continue
        policies = targets[key] = {}
        items = target.get("Policies")
        if isinstance(items, (list, tuple)):
            for item in items:
                if isinstance(item, Mapping) and isinstance(policy_id := item.get("Id"), str):
                    # 5.8 keeps the first record per policy ID and reports duplicates.
                    policies.setdefault(policy_id, item.get("Content"))
    return targets


def _scp_context(scps, entries, used, account_id):
    org, saved_scps = entries.get(ORG), entries.get(SCPS)
    org_observation = _org_context(org.data, []) if not _entry_gap(org) else None
    scp_observation, chain = (
        _chain_context(saved_scps.data, account_id, [])
        if not _entry_gap(saved_scps)
        else (None, None)
    )
    sources = {ORG: org_observation, SCPS: scp_observation}
    context = scps["account_context"]
    result = {**scps, "context_evidence": [], "coverage_evidence": [], "policies": []}
    if scps["applicability"] == "not applicable":
        supporting = (False, None) if context == "standalone" else (True, account_id)
        result["context_evidence"] = [key for key, value in sources.items() if value == supporting]
        result["reasons"] = [f"Saved evidence verifies a {context} account; SCPs do not apply."]
        return result

    if context == "member":
        result["context_evidence"] = [key for key, value in sources.items() if value and value[1]]
    result["coverage_evidence"] = [key for key in (ORG, SCPS) if key in used]
    targets = _scp_documents(chain)
    for policy in scps["policies"]:
        row = dict(policy)
        result["policies"].append(row)
        if policy["document"]["status"] != "readable":
            continue
        raw = targets.get(policy["target_id"], {}).get(policy["policy_id"])
        if raw is None:
            row.update(statements=[], statement_gaps=[{"reason": "Ambiguous saved SCP target."}])
        else:
            row.update(_limit_statements(parse_policy(raw)["Statement"]))
        if row["statement_gaps"] and result["coverage"] == "complete":
            result["coverage"] = "partial"
    return result


def _limit_context(rows, entries, documents, account_id, unverified_sources):
    limits = permissions_limits(
        entries, account_id=account_id, unverified_sources=unverified_sources
    )
    identities = {(row["identity_kind"], row["identity"]) for row in rows if row["signals"]}
    boundaries = [
        _boundary_context(boundary, documents, account_id)
        for boundary in limits["permissions_boundaries"]["identities"]
        if (boundary["identity_kind"], boundary["identity"]) in identities
    ]
    scps = _scp_context(
        limits["service_control_policies"], entries, limits["evidence_keys"], account_id
    )
    keys = set(scps["context_evidence"]) | set(scps["coverage_evidence"])
    for boundary in boundaries:
        keys.add(boundary["attachment_evidence"])
        if key := boundary.get("document", {}).get("evidence_key"):
            keys.add(key)
    return {
        "permissions_boundaries": boundaries,
        "service_control_policies": scps,
    }, keys


def privilege_change(
    entries: Mapping[str, EvidenceEntry],
    *,
    account_id: str | None = None,
    unverified_sources: Collection[str] = (),
) -> dict:
    """Keep grants, declared limits, and unconfirmed effective scope distinct."""
    return review_assigned_allows(
        entries,
        account_id=account_id,
        unverified_sources=unverified_sources,
        classify_actions=_governance_signal,
        observed_label=_OBSERVED,
        scope=_SCOPE,
    )


def review_assigned_allows(
    entries: Mapping[str, EvidenceEntry],
    *,
    account_id: str | None,
    unverified_sources: Collection[str],
    classify_actions: Callable[[list[str]], dict | None],
    observed_label: str,
    scope: str,
) -> dict:
    """Review declared Allows with 5.2 assignment evidence and separate 5.8 limit context.

    The classifier receives declared Action patterns and returns signal metadata, or None
    if no action matches the point's vocabulary.
    """
    entries = {key: entry for key, entry in entries.items() if key not in unverified_sources}
    assignments = policy_assignments(entries)
    rows = assignments["assignments"]
    gaps = assignments["assignment_gaps"]
    if AUTH in unverified_sources:
        gaps = [f"{AUTH}: Saved evidence source could not be verified."]
    if rows:
        documents = _SavedDocuments(entries, complete_scp_chain=False)
        rows = [
            _review_assignment(row, documents, unverified_sources, classify_actions, observed_label)
            for row in rows
        ]
    observed = any(row["signals"] for row in rows)
    covered = observed or any(row["observation"] == _NOT_OBSERVED for row in rows)
    incomplete = assignments["assignment_coverage"] != "complete" or any(
        row["document"]["status"] != "readable" or row["statement_gaps"] for row in rows
    )
    limit_context, limit_keys = {}, set()
    if observed:
        for row in rows:
            if row["signals"]:
                row["effective_scope"] = "unconfirmed"
        limit_context, limit_keys = _limit_context(
            rows, entries, documents, account_id, unverified_sources
        )
    return {
        "scope": scope,
        "coverage": ("partial" if covered else "unavailable") if incomplete else "complete",
        "observation": observed_label if observed else "unknown" if incomplete else _NOT_OBSERVED,
        "assignment_gaps": gaps,
        "assignments": rows,
        **limit_context,
        "evidence_keys": sorted(limit_keys.union(assignments["evidence_keys"])),
    }
