"""Observe permissions boundaries and SCP coverage without evaluating effective access."""

import re
from collections import Counter
from collections.abc import Collection, Mapping
from functools import cache

from drystone.core.evidence import EvidenceEntry
from drystone.facts.iam.iam_entities import iter_entities
from drystone.facts.iam.policy_assignments import (
    _POLICY_ARN,
    AUTH,
    MANAGED,
    _document,
    _document_status,
    _entry_gap,
    _local_document,
    _policy_index,
)

FACT = "drystone.facts.iam.permissions_limits:permissions_limits"
ORG = "organizations/organization"
SCPS = "organizations/effective_scps"
EVIDENCE_KEYS = (AUTH, MANAGED, ORG, SCPS)
_ACCOUNT = re.compile(r"[0-9]{12}")
_ORGANIZATION = re.compile(r"o-[a-z0-9]{10,32}")
_SCP_ID = re.compile(r"p-[A-Za-z0-9_]+")
_TARGETS = {
    "ACCOUNT": _ACCOUNT,
    "ORGANIZATIONAL_UNIT": re.compile(r"ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}"),
    "ROOT": re.compile(r"r-[a-z0-9]{4,32}"),
}


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def permissions_limits(
    entries: Mapping[str, EvidenceEntry],
    *,
    account_id: str | None,
    unverified_sources: Collection[str] = (),
) -> dict:
    """Preserve independent observations when other saved sources cannot be used."""
    used = set()

    def source(key):
        if key in unverified_sources:
            return None, "Saved evidence source could not be verified."
        entry = entries.get(key)
        if entry is not None:
            used.add(key)
        if reason := _entry_gap(entry):
            return None, reason
        return entry.data, None

    return {
        "scope": (
            "Saved IAM user and role permissions boundaries and account-level SCP evidence only; "
            "effective permissions are not evaluated. Resource control policies (RCPs), "
            "session policies, and resource policies are outside this review. "
            "SCP applicability to the account is not a determination for an individual principal."
        ),
        "permissions_boundaries": _boundaries(source, used),
        "service_control_policies": _scps(source, account_id),
        "evidence_keys": sorted(used),
    }


def _boundaries(source, used):
    auth, problem = source(AUTH)
    if problem or not isinstance(auth, Mapping):
        reason = problem or "Malformed authorization details; expected an object."
        return {
            "attachment_coverage": "unknown",
            "reasons": [f"{AUTH}: {reason}"],
            "identities": [],
        }

    @cache
    def document_index(key):
        if key == AUTH:
            rows = auth.get("Policies")
            if rows is None:
                return None, _document("unavailable", AUTH, "Policies inventory not saved.")
        else:
            rows, problem = source(MANAGED)
            if problem:
                return None, _document("unavailable", MANAGED if MANAGED in used else None, problem)
        if not isinstance(rows, (list, tuple)):
            return None, _document("malformed", key, "Malformed managed policy inventory.")
        return _policy_index(rows), None

    @cache
    def document(arn, key):
        index, problem = document_index(key)
        if problem:
            return problem
        policies = index.get(arn, ())
        if not policies:
            return _document("unavailable", key, "Policy document not found in saved inventory.")
        if len(policies) != 1:
            return _document("malformed", key, "Duplicate policy records for this ARN.")
        policy = policies[0]
        return (
            _local_document(policy)
            if key == AUTH
            else _document_status(policy.get("Document"), key)
        )

    reasons, identities = [], []
    for kind in ("user", "role"):
        field = kind.title()
        section = f"{field}DetailList"
        try:
            rows = iter_entities(auth, [(section, f"{field}Name", kind)])
        except TypeError:
            reasons.append(f"Missing or malformed {section}.")
            continue
        names = Counter(row.name for row in rows if row.readable)
        reasons.extend(
            f"Duplicate IAM identity: {kind}/{name}." for name, n in names.items() if n > 1
        )
        for row in rows:
            if not row.readable:
                reasons.append(f"Malformed {section} entry at position {row.position + 1}.")
                continue
            identity = {
                "identity_kind": kind,
                "identity": row.name,
                "attachment_evidence": AUTH,
                "attachment": "unknown",
            }
            if isinstance(arn := row.entity.get("Arn"), str) and arn:
                identity["identity_arn"] = arn
            identities.append(identity)
            if "PermissionsBoundary" not in row.entity:
                if names[row.name] == 1:
                    identity["attachment"] = "not attached"
                continue
            boundary = row.entity["PermissionsBoundary"]
            arn = boundary.get("PermissionsBoundaryArn") if isinstance(boundary, Mapping) else None
            match = _POLICY_ARN.fullmatch(arn) if isinstance(arn, str) else None
            if match is None:
                reasons.append(f"Malformed PermissionsBoundary for {row.resource_id}.")
                continue
            policy_type = boundary.get("PermissionsBoundaryType", "PermissionsBoundaryPolicy")
            if policy_type != "PermissionsBoundaryPolicy":
                reasons.append(f"Unsupported PermissionsBoundaryType for {row.resource_id}.")
            key = MANAGED if match[1] == "aws" else AUTH
            identity.update(attachment="attached", policy_arn=arn, document=document(arn, key))
    coverage = ("partial" if identities else "unknown") if reasons else "complete"
    return {"attachment_coverage": coverage, "reasons": reasons, "identities": identities}


def _org_context(data, reasons):
    if isinstance(data, Mapping) and {"organization_id", "management_account_id"} <= data.keys():
        organization, manager = data["organization_id"], data["management_account_id"]
        if organization is None and manager is None:
            return False, None  # explicit standalone result from DescribeOrganization
        if _matches(_ORGANIZATION, organization) and (
            manager is None or _matches(_ACCOUNT, manager)
        ):
            return True, manager
    reasons.append(f"{ORG}: Malformed organization context.")
    return None


def _chain_context(data, account_id, reasons):
    if not isinstance(data, Mapping):
        reasons.append(f"{SCPS}: Malformed SCP evidence; expected an object.")
        return None, None
    if not _matches(_ACCOUNT, account_id) or data.get("account_id") != account_id:
        reasons.append(f"{SCPS}: Saved SCP evidence does not identify the audited account.")
        return None, None
    manager, chain = data.get("management_account_id"), data.get("chain")
    if not _matches(_ACCOUNT, manager):
        if (
            "management_account_id" in data
            and manager is None
            and isinstance(chain, (list, tuple))
            and not chain
        ):
            return (False, None), None  # collector's standalone sentinel
        if manager is not None or "management_account_id" not in data:
            reasons.append(f"{SCPS}: Missing or malformed management account ID.")
        manager = None
    if not isinstance(chain, (list, tuple)):
        reasons.append(f"{SCPS}: Missing or malformed SCP chain.")
        chain = None
    return ((True, manager) if manager is not None else None), chain


def _chain_policies(chain, account_id, reasons):
    policies, seen = [], set()
    topology_ok = len(chain) >= 2
    inventories_ok = True
    for position, target in enumerate(chain):
        target_id = target.get("TargetId") if isinstance(target, Mapping) else None
        kind = target.get("Type") if isinstance(target, Mapping) else None
        if (
            not isinstance(kind, str)
            or kind not in _TARGETS
            or not _matches(_TARGETS[kind], target_id)
        ):
            reasons.append(f"Malformed SCP chain target at position {position + 1}.")
            topology_ok = False
            continue
        expected = (
            "ACCOUNT"
            if position == 0
            else ("ROOT" if position == len(chain) - 1 else "ORGANIZATIONAL_UNIT")
        )
        if kind != expected or target_id in seen or (kind == "ACCOUNT" and target_id != account_id):
            topology_ok = False
        seen.add(target_id)
        items = target.get("Policies")
        if not isinstance(items, (list, tuple)):
            reasons.append(f"Missing or malformed SCP policy list for {target_id}.")
            inventories_ok = False
            continue
        ids = set()
        for item in items:
            policy_id = item.get("Id") if isinstance(item, Mapping) else None
            if not _matches(_SCP_ID, policy_id):
                reasons.append(f"Missing or malformed SCP policy ID for {target_id}.")
                inventories_ok = False
                continue
            if policy_id in ids:
                reasons.append(f"Duplicate SCP policy {policy_id} for {target_id}.")
                inventories_ok = False
            ids.add(policy_id)
            doc = _document_status(item.get("Content"), SCPS)
            inventories_ok &= doc["status"] == "readable"
            row = {
                "target_id": target_id,
                "target_type": kind,
                "policy_id": policy_id,
                "document": doc,
            }
            if isinstance(name := item.get("Name"), str) and name:
                row["policy_name"] = name
            policies.append(row)
    if not topology_ok:
        reasons.append(
            "The saved SCP chain does not establish a path from the audited account to the root."
        )
    return policies, topology_ok, inventories_ok


def _scps(source, account_id):
    reasons, policies, context = [], [], []
    org, org_gap = source(ORG)
    if not org_gap and (observation := _org_context(org, reasons)) is not None:
        context.append(observation)
    scps, scp_gap = source(SCPS)
    topology_ok = inventories_ok = False
    if scp_gap:
        reasons.append(f"{SCPS}: {scp_gap}")
    else:
        observation, chain = _chain_context(scps, account_id, reasons)
        if chain is not None:
            policies, topology_ok, inventories_ok = _chain_policies(chain, account_id, reasons)
        if observation is not None:
            context.append(observation)
        elif topology_ok:
            context.append((True, None))

    managers = {manager for _, manager in context if manager is not None}
    account_context = applicability = coverage = "unknown"
    if len(managers) > 1 or len({in_org for in_org, _ in context}) > 1:
        reasons.append("Saved Organizations sources conflict about account context.")
    elif context and not context[0][0]:
        account_context = "standalone"
        reasons.append("Saved evidence verifies a standalone account; SCPs do not apply.")
    elif managers and _matches(_ACCOUNT, account_id):
        account_context = "management" if account_id in managers else "member"
        if account_context == "management":
            reasons.append("Saved evidence verifies the management account; SCPs do not apply.")
    else:
        if org_gap:
            reasons.append(f"{ORG}: {org_gap}")
        reasons.append("The audited account's status as management or member is unverified.")

    if account_context in ("standalone", "management"):
        applicability, coverage = "not applicable", "not needed"
    elif policies:
        if account_context == "member" and topology_ok:
            applicability = "applicable"
        coverage = "complete" if applicability == "applicable" and inventories_ok else "partial"
    elif topology_ok:
        reasons.append("No SCP attachment was identified; SCP applicability is unverified.")
    for policy in policies:
        policy["applicability"] = applicability
    return {
        "account_context": account_context,
        "applicability": applicability,
        "coverage": coverage,
        "reasons": reasons,
        "policies": policies,
    }
