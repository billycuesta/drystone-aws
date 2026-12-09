"""Classify the account scope of saved role trust declarations, not effective access."""

from collections.abc import Collection, Mapping

from drystone.core.evidence import EvidenceEntry
from drystone.facts.iam.permissions_limits import (
    _ACCOUNT,
    _TARGETS,
    ORG,
    SCPS,
    _matches,
    _org_context,
)
from drystone.facts.iam.policy_assignments import _entry_gap
from drystone.facts.iam.role_trust import AUTH, role_trust

FACT = "drystone.facts.iam.cross_account_trust:cross_account_trust"
EVIDENCE_KEYS = (AUTH, ORG, SCPS)
_SCOPE = (
    "Account classifications describe only the principals named in saved role trust statements. "
    "Role and statement indexes are zero-based. The account_scope field is relative to the role "
    "owner; classification is relative to the audited account. An account-level principal does not "
    "establish access by the root user or by every identity. Deny and exclusions are not "
    "positive grants. Allow, wildcards and conditions are not effective access verdicts. "
    "Organization conditions describe declared scope, not account membership. "
    "Federated principals and conditions do not establish provider attribution. "
    "Auditor statements are separate from saved evidence and do not establish membership."
)
_SCOPE_GAP = "Saved snapshot scope could not be verified for the audited account and partition."


def _scp_context(data, account_id, reasons):
    """Read organization context from the saved collector result, not its policy documents."""
    manager, chain = data.get("management_account_id"), data.get("chain")
    if "management_account_id" not in data or (
        manager is not None and not _matches(_ACCOUNT, manager)
    ):
        reasons.append("Missing or malformed management account ID.")
        return None
    if isinstance(chain, (tuple, list)):
        if not chain and manager is None:
            # The collector records this only for an explicit OrganizationsNotInUse response.
            return False, None
        if len(chain) >= 2:
            previous = set()
            for index, row in enumerate(chain):
                kind = (
                    "ACCOUNT"
                    if index == 0
                    else "ROOT"
                    if index == len(chain) - 1
                    else "ORGANIZATIONAL_UNIT"
                )
                target = row.get("TargetId") if isinstance(row, Mapping) else None
                if (
                    not _matches(_TARGETS[kind], target)
                    or row.get("Type") != kind
                    or target in previous
                    or (index == 0 and target != account_id)
                ):
                    break
                previous.add(target)
            else:
                return True, manager
    reasons.append("Saved SCP chain does not link the audited account to the root.")
    return None


def _organization_context(
    entries, account_id, partition, verified_scope_sources, unverified_sources
):
    gaps, cited, observations = {}, [], {}
    invalid_context = False
    for key in (ORG, SCPS):
        if key in unverified_sources:
            gaps[key] = ["Saved evidence source could not be verified."]
            continue
        entry = entries.get(key)
        if entry is not None:
            cited.append(key)
        if reason := _entry_gap(entry):
            gaps[key] = [reason]
            continue
        if key not in verified_scope_sources:
            gaps[key] = [_SCOPE_GAP]
            continue
        data = entry.data
        if not isinstance(data, Mapping):
            gaps[key] = ["Malformed organization context."]
            invalid_context = True
        elif (
            data.get("account_id", account_id if key == ORG else None) != account_id
            or data.get("partition", partition) != partition
        ):
            gaps[key] = ["Organization context does not match the audited account and partition."]
            invalid_context = True
        else:
            reasons = []
            context = (
                _org_context(data, reasons)
                if key == ORG
                else _scp_context(data, account_id, reasons)
            )
            if context is not None:
                observations[key] = context
            if reasons:
                gaps[key] = reasons
                invalid_context = True

    statuses = {in_org for in_org, _ in observations.values()}
    managers = {manager for _, manager in observations.values() if manager is not None}
    context = {"status": "unverified", "evidence_keys": []}
    if len(statuses) > 1 or len(managers) > 1:
        for key in observations:
            gaps[key] = ["Saved Organizations sources conflict about the audited account."]
    # A collected but inconsistent payload from this scope is not the same as an absent
    # or denied source. Preserve its gap without affirming ambiguous organization context.
    if invalid_context or len(statuses) > 1 or len(managers) > 1:
        return context, gaps, cited
    if statuses == {False}:
        context = {"status": "standalone", "evidence_keys": list(observations)}
    elif statuses == {True}:
        context = {"status": "in organization", "evidence_keys": list(observations)}
        if managers:
            context["management_account_id"] = next(iter(managers))
            context["management_evidence_keys"] = [
                key for key, (_, manager) in observations.items() if manager is not None
            ]
    return context, gaps, cited


def _classify_principal(principal, role_in_scope, account_id, partition, context):
    kind = principal["kind"]
    if kind == "federated":
        return {**principal, "attribution": "unverified"}
    if kind not in {"AWS", "account", "named identity"}:
        return principal
    candidate = principal.get("account_id")
    row = {**principal, "classification": "membership unverified"}
    if not role_in_scope:
        row["classification_reason"] = (
            "Role owner is unverified in the audited account and partition."
        )
    elif candidate is None:
        row["classification_reason"] = "The principal does not identify a readable AWS account."
    elif principal.get("partition") != partition:
        row["classification_reason"] = "The principal is not in the audited partition."
    elif candidate == account_id:
        row.update(classification="same-account", classification_evidence_keys=[AUTH])
    elif context["status"] == "standalone":
        row.update(
            classification="outside organizational scope",
            classification_evidence_keys=[AUTH, *context["evidence_keys"]],
        )
    elif candidate == context.get("management_account_id"):
        row.update(
            classification="within organization",
            classification_evidence_keys=[AUTH, *context["management_evidence_keys"]],
        )
    else:
        row["classification_reason"] = (
            "No consistent saved organization context verifies this distinct account's membership."
        )
    return row


def cross_account_trust(
    entries: Mapping[str, EvidenceEntry],
    *,
    account_id: str | None,
    partition: str | None,
    verified_scope_sources: Collection[str] = (),
    unverified_sources: Collection[str] = (),
) -> dict:
    trust = role_trust(entries, unverified_sources=unverified_sources)
    context, gaps, cited = _organization_context(
        entries, account_id, partition, verified_scope_sources, unverified_sources
    )
    gaps.update(trust["gaps"])
    if AUTH in trust["evidence_keys"] and AUTH not in verified_scope_sources:
        gaps.setdefault(AUTH, []).append(_SCOPE_GAP)
    roles = []
    for role in trust["roles"]:
        role_in_scope = (
            AUTH in verified_scope_sources
            and role.get("role_account_id") == account_id
            and role.get("role_partition") == partition
        )
        statements = []
        for original in role["statements"]:
            fields = ("principals", "excluded_principals")
            if not any(p["kind"] != "service" for field in fields for p in original.get(field, ())):
                continue  # 5.5 remains the full trust inventory.
            statement = dict(original)
            for field in fields:
                if field in statement:
                    statement[field] = [
                        _classify_principal(p, role_in_scope, account_id, partition, context)
                        for p in statement[field]
                    ]
            if (
                statement["action_field"] == "NotAction"
                or statement.get("principal_field") == "NotPrincipal"
                or "excluded_principals" in statement
                or "NotResource" in statement
            ):
                statement["declaration"] = "exclusion"
            else:
                statement["declaration"] = statement["effect"].lower()
            statements.append(statement)
        if statements:
            roles.append({**role, "statements": statements})
    return {
        "scope": _SCOPE,
        "roles": roles,
        "organization_context": context,
        "evidence_keys": [*trust["evidence_keys"], *cited],
        "gaps": gaps,
    }
