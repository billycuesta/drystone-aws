"""Observe administrative grants and narrowly scoped restrictions in saved IAM evidence."""

import re
from collections import defaultdict
from collections.abc import Collection, Mapping
from functools import cache

from drystone.core.evidence import EvidenceEntry
from drystone.facts.iam.actions import action_matches
from drystone.facts.iam.evaluate import DecisionStatus, evaluate
from drystone.facts.iam.iam_entities import entity_list
from drystone.facts.iam.permissions_limits import EVIDENCE_KEYS, SCPS, permissions_limits
from drystone.facts.iam.policy import parse_policy
from drystone.facts.iam.policy_assignments import (
    AUTH,
    MANAGED,
    _entities,
    _entry_gap,
    _policy_index,
    policy_assignments,
)

FACT = "drystone.facts.iam.administrative_permissions:administrative_permissions"
# This account-level read has no resource-level authorization. It is not a proxy for admin.
_ACTION = "iam:ListAccountAliases"
_RESOURCE = "*"
_PRINCIPAL_ARN = re.compile(r"arn:([\w-]+):iam::([0-9]{12}):(user|role)/([^\s*?${}]+)")
_ADMIN_ARN = re.compile(r"arn:[\w-]+:iam::aws:policy/AdministratorAccess")
_IAM_ACTION = re.compile(r"iam:[a-z0-9*?]+", re.IGNORECASE)
_STATEMENT_FIELDS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}
_EFFECTIVE_LIMIT = (
    "This saved-evidence review does not establish full administration. It does not model "
    "session policies, resource policies, RCPs, or all request conditions."
)


class _SavedDocuments:
    """Resolve bodies only after the assignment or limit fact verified the document record."""

    def __init__(self, entries, *, complete_scp_chain):
        auth = entries[AUTH].data  # Assignment rows require readable authorization details.
        managed = entries.get(MANAGED)
        self.entities = {kind: _entities(auth, kind, []) for kind in ("user", "role", "group")}
        self.policies = {
            key: _policy_index(rows)
            for key, rows in (
                (AUTH, auth.get("Policies")),
                (MANAGED, managed.data if managed else None),
            )
            if isinstance(rows, (list, tuple)) and (key == AUTH or not _entry_gap(managed))
        }
        self.managed_statements = cache(self._managed_statements)
        self.scps = (
            {
                (target["TargetId"], policy["Id"]): parse_policy(policy["Content"])["Statement"]
                for target in entries[SCPS].data["chain"]
                for policy in target["Policies"]
            }
            if complete_scp_chain
            else {}
        )

    def statements(self, policy, source, *, inline_owner=None):
        if inline_owner:
            kind, name = inline_owner
            entity = self.entities[kind][name]
            rows = entity_list(entity, f"{kind.title()}PolicyList")
            matches = [
                row for row in rows if isinstance(row, Mapping) and row.get("PolicyName") == policy
            ]
            if len(matches) != 1:
                return None
            return parse_policy(matches[0]["PolicyDocument"])["Statement"]
        return self.managed_statements(policy, source)

    def _managed_statements(self, policy, source):
        (record,) = self.policies[source][policy]
        if source == AUTH:
            default = record.get("DefaultVersionId")
            record = next(
                row
                for row in record["PolicyVersionList"]
                if row.get("IsDefaultVersion") is True
                or (isinstance(default, str) and row.get("VersionId") == default)
            )
        return parse_policy(record["Document"])["Statement"]


def _source_gap(key):
    return f"{key}: Saved evidence source could not be verified."


def _condition_keys(condition):
    """Describe the relevant operators and keys without copying arbitrary policy values."""
    return {
        operator: list(values) if isinstance(values, Mapping) else []
        for operator, values in condition.items()
    }


def _condition_gap(condition, context):
    for operator, values in condition.items():
        if operator != "StringEquals":
            return f"unsupported condition operator {operator}"
        if not isinstance(values, Mapping) or not values:
            return "malformed condition"
        for key, expected in values.items():
            if not isinstance(key, str) or key.casefold() not in context:
                return f"condition context for {key} was not established"
            expected = expected if isinstance(expected, (list, tuple)) else [expected]
            if not expected or any(
                not isinstance(value, str) or "${" in value for value in expected
            ):
                return "unsupported or malformed condition values"
    return None


def _evaluate_statement(statement, context):
    """Return a scoped decision (or an explicit gap); never assume missing request keys."""
    if not context:
        return None, "the principal ARN was not verified for this account"
    if (
        statement.keys() - _STATEMENT_FIELDS
        or "NotAction" in statement
        or "NotResource" in statement
    ):
        return None, "unsupported statement fields or exclusion selectors"
    if not all(statement.get(field) and all(statement[field]) for field in ("Action", "Resource")):
        return None, "malformed action or resource selectors"
    actions = statement["Action"]
    if not any(action_matches(pattern, _ACTION) for pattern in actions):
        return DecisionStatus.NOT_ALLOWED, None
    if not any(
        (pattern == "*" or _IAM_ACTION.fullmatch(pattern)) and action_matches(pattern, _ACTION)
        for pattern in actions
    ):
        return None, "unsupported action pattern for the evaluated request"
    if _RESOURCE not in statement["Resource"]:
        # For this action a concrete ARN is not a match. Do not apply the generic
        # glob matcher to the request's '*' placeholder as if it were a resource ARN.
        if all(resource.startswith("arn:") for resource in statement["Resource"]):
            return DecisionStatus.NOT_ALLOWED, None
        return None, "unsupported resource pattern for an account-level request"
    if gap := _condition_gap(statement.get("Condition", {}), {key.casefold() for key in context}):
        return None, gap
    decision = evaluate(({"Statement": statement},), _ACTION, _RESOURCE, context)
    return decision.status, decision.reason


def _decision_evidence(statements, origin, context, reasons, denials, *, matching_grants=None):
    unresolved_allow = False
    fixed = {key.casefold(): value for key, value in context.items()}
    for index, statement in enumerate(statements, 1):
        status, reason = _evaluate_statement(statement, context)
        effect = statement["Effect"]
        reference = f"{origin['layer']} {origin['policy']} statement {index}"
        if reason:
            reasons.append(f"{reference}: {effect} unresolved ({reason}).")
        elif status is DecisionStatus.NOT_ALLOWED and effect == "Deny":
            reasons.append(
                f"{reference}: Deny did not match this request; wider scope not evaluated."
            )
        if effect == "Allow":
            unresolved_allow |= status in (None, DecisionStatus.UNKNOWN)
        matches = denials if status is DecisionStatus.DENY else matching_grants
        if matches is not None and status in (DecisionStatus.ALLOW, DecisionStatus.DENY):
            # Record what matched, not arbitrary values from the policy document.
            condition = statement.get("Condition", {})
            matches.append(
                {
                    **origin,
                    "statement": index,
                    "conditions": {
                        operator: {key: fixed[key.casefold()] for key in keys}
                        for operator, keys in condition.items()
                    },
                }
            )
    return unresolved_allow


def _identity_context(row, account_id):
    arn = row.get("identity_arn", "")
    match = _PRINCIPAL_ARN.fullmatch(arn)
    if not match or (match[2], match[3], match[4].rsplit("/", 1)[-1]) != (
        account_id,
        row["identity_kind"],
        row["identity"],
    ):
        return {}, None
    return {"aws:PrincipalAccount": account_id, "aws:PrincipalArn": arn}, match


def _compatible_policy_arn(arn, principal):
    return not principal or arn.startswith(
        (f"arn:{principal[1]}:iam::aws:policy/", f"arn:{principal[1]}:iam::{principal[2]}:policy/")
    )


def _assignment_statements(row, docs, unverified):
    doc = row["document"]
    aws_policy = row["policy_kind"] == "managed" and ":iam::aws:policy/" in row["policy"]
    if aws_policy and MANAGED in unverified:
        row["document"] = {"status": "unavailable", "reason": _source_gap(MANAGED)}
        return None
    if doc["status"] != "readable":
        return None
    owner = None
    if row["policy_kind"] == "inline":
        owner = (
            ("group", row["via_group"])
            if row["route"] == "group"
            else (row["identity_kind"], row["identity"])
        )
    statements = docs.statements(row["policy"], doc["evidence_key"], inline_owner=owner)
    if statements is None:
        row["document"] = {
            "status": "malformed",
            "reason": "Inline policy name is ambiguous.",
            "evidence_key": AUTH,
        }
    return statements


def _administrative_grants(row, statements, principal):
    scope = [
        {
            **row,
            "observation": "readable administrative grant",
            "statement": index,
            "condition_keys": _condition_keys(statement.get("Condition", {})),
        }
        for index, statement in enumerate(statements or (), 1)
        if statement["Effect"] == "Allow"
        and "*" in statement.get("Action", ())
        and "*" in statement.get("Resource", ())
        and not statement.keys() - _STATEMENT_FIELDS
    ]
    if (
        not scope
        and row["policy_kind"] == "managed"
        and _ADMIN_ARN.fullmatch(row["policy"])
        and _compatible_policy_arn(row["policy"], principal)
    ):
        scope.append({**row, "observation": "AWS-managed administrative policy attachment"})
    return scope


def _check_limits(row, boundary, scps, docs, principal, context, reasons, denials):
    if not boundary or boundary["attachment"] == "unknown":
        reasons.append("The identity's permissions boundary attachment is unresolved.")
    elif boundary["attachment"] == "attached":
        doc = boundary["document"]
        kind, name = row["identity_kind"], row["identity"]
        attachment = docs.entities[kind][name]["PermissionsBoundary"]
        if (
            attachment.get("PermissionsBoundaryType", "PermissionsBoundaryPolicy")
            != "PermissionsBoundaryPolicy"
        ):
            reasons.append("The attached permissions boundary type is unsupported.")
        elif not _compatible_policy_arn(boundary["policy_arn"], principal):
            reasons.append("The permissions boundary ARN conflicts with the saved identity ARN.")
        elif doc["status"] != "readable":
            reasons.append(f"Permissions boundary {boundary['policy_arn']}: {doc['reason']}")
        else:
            policy, key = boundary["policy_arn"], doc["evidence_key"]
            origin = {
                "layer": "permissions boundary",
                "policy": policy,
                "evidence_key": key,
                "attachment_evidence": AUTH,
            }
            _decision_evidence(
                docs.managed_statements(policy, key), origin, context, reasons, denials
            )
            reasons.append(
                "The attached permissions boundary's full Allow coverage was not evaluated."
            )
    if scps["applicability"] == "not applicable":
        return
    if principal and principal[3] == "role" and principal[4].startswith("aws-service-role/"):
        reasons.append("The saved service-linked role is not subject to SCPs.")
    elif scps["coverage"] != "complete":
        reasons.append(
            "SCP applicability or policy coverage is unresolved; see service_control_policies."
        )
    elif principal:
        for policy in scps["policies"]:
            target, policy_id = policy["target_id"], policy["policy_id"]
            origin = {
                "layer": "SCP",
                "policy": policy_id,
                "target_id": target,
                "evidence_key": SCPS,
            }
            _decision_evidence(
                docs.scps[target, policy_id],
                origin,
                context,
                reasons,
                denials,
            )
        reasons.append("The applicable SCP chain's Allow coverage was not evaluated.")


def _identity_result(rows, boundary, scps, docs, account_id, complete, unverified):
    identity = {
        key: rows[0][key] for key in ("identity_kind", "identity", "identity_arn") if key in rows[0]
    }
    context, principal = _identity_context(identity, account_id)
    grants, matching_grants, denials, reasons = [], [], [], []
    unresolved = not complete or not context
    if not context:
        reasons.append(
            "The identity's principal ARN could not be verified for the audited account."
        )
    if not complete:
        reasons.append("Identity policy assignment coverage is incomplete; see coverage_gaps.")
    for assignment in rows:
        if assignment["policy_kind"] == "managed" and not _compatible_policy_arn(
            assignment["policy"], principal
        ):
            unresolved = True
            reasons.append(
                f"Policy {assignment['policy']}: ARN conflicts with the saved identity ARN."
            )
            continue
        assignment = dict(assignment)
        statements = _assignment_statements(assignment, docs, unverified)
        row = {key: value for key, value in assignment.items() if key not in identity}
        grants.extend(_administrative_grants(row, statements, principal))
        if statements is None:
            unresolved = True
            reasons.append(f"Identity policy {row['policy']}: {row['document']['reason']}")
            continue
        origin = {
            "layer": "identity policy",
            "policy": row["policy"],
            "route": row["route"],
            "assignment_evidence": AUTH,
            "evidence_key": row["document"]["evidence_key"],
        }
        if "via_group" in row:
            origin["via_group"] = row["via_group"]
        unresolved |= _decision_evidence(
            statements, origin, context, reasons, denials, matching_grants=matching_grants
        )
    _check_limits(identity, boundary, scps, docs, principal, context, reasons, denials)
    if denials:
        reasons.append("An explicit denial was supported for the evaluated request only.")
    return {
        **identity,
        "administrative_grants": grants,
        "permissions_boundary": {
            key: value for key, value in (boundary or {}).items() if key not in identity
        },
        "evaluated_request": {
            "action": _ACTION,
            "resource": _RESOURCE,
            "context": context,
            "grant_observation": "grant observed"
            if matching_grants
            else ("unknown" if unresolved else "no grant observed"),
            "matching_grants": matching_grants,
            "status": "explicitly denied" if denials else "inconclusive",
            "explicit_denials": denials,
        },
        "effective_administration": {
            "status": "inconclusive",
            "reasons": [*dict.fromkeys(reasons), _EFFECTIVE_LIMIT],
        },
    }, unresolved


def administrative_permissions(
    entries: Mapping[str, EvidenceEntry],
    *,
    account_id: str | None,
    unverified_sources: Collection[str] = (),
) -> dict:
    """Separate observed administrative grants from limited request-level conclusions."""
    verified = {
        key: entries[key]
        for key in EVIDENCE_KEYS
        if key in entries and key not in unverified_sources
    }
    assignment = policy_assignments(verified)
    limits = permissions_limits(
        verified, account_id=account_id, unverified_sources=unverified_sources
    )
    scps = limits["service_control_policies"]
    coverage_gaps = [_source_gap(key) for key in (AUTH, MANAGED) if key in unverified_sources]
    coverage_gaps.extend(
        gap
        for gap in assignment["assignment_gaps"]
        if not (AUTH in unverified_sources and gap.startswith(f"{AUTH}:"))
    )
    complete = assignment["assignment_coverage"] == "complete"
    groups = defaultdict(list)
    for row in assignment["assignments"]:
        groups[row["identity_kind"], row["identity"]].append(row)
    boundaries = {
        (row["identity_kind"], row["identity"]): row
        for row in limits["permissions_boundaries"]["identities"]
    }
    rows, unresolved = [], not complete
    if groups:
        docs = _SavedDocuments(verified, complete_scp_chain=scps["coverage"] == "complete")
        for identity, policies in groups.items():
            row, gap = _identity_result(
                policies,
                boundaries.get(identity),
                scps,
                docs,
                account_id,
                complete,
                unverified_sources,
            )
            rows.append(row)
            unresolved |= gap
    observed = any(row["administrative_grants"] for row in rows)
    return {
        "scope": (
            "Saved IAM user and role policy assignments. Administrative scope is a recognized "
            "AWS-managed attachment or a readable Allow with Action '*' and Resource '*'. "
            "It does not establish effective access. The scoped read uses saved identity policies "
            "and supported explicit restrictions. Resource '*' denotes an account-level request."
        ),
        "administrative_scope": "observed"
        if observed
        else ("unknown" if unresolved else "not observed"),
        "assignment_coverage": assignment["assignment_coverage"],
        "coverage_gaps": coverage_gaps,
        "service_control_policies": scps,
        "identities": rows,
        "evidence_keys": sorted(set(assignment["evidence_keys"]) | set(limits["evidence_keys"])),
    }
