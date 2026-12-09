"""Observed IAM policy assignments from saved authorization details, not effective rights."""

import re
from collections import defaultdict
from collections.abc import Mapping
from functools import cache

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.iam_entities import entity_list, iter_entities
from drystone.facts.iam.policy import PolicyError, parse_policy

FACT = "drystone.facts.iam.policy_assignments:policy_assignments"
AUTH = "iam/authorization_details"
MANAGED = "iam/managed_policy_documents"
EVIDENCE_KEYS = (AUTH, MANAGED)
_POLICY_ARN = re.compile(r"arn:[\w-]+:iam::(aws|[0-9]{12}):policy/\S+")


def _entry_gap(entry: EvidenceEntry | None) -> str | None:
    if entry is None:
        return "Evidence not collected."
    if entry.status is not CollectionStatus.collected:
        return f"Evidence unavailable: {entry.status.value}."
    return None


def _document(status, source, reason=None):
    result = {"status": status}
    if source is not None:
        result["evidence_key"] = source
    if reason is not None:
        result["reason"] = reason
    return result


def _document_status(raw, source):
    if raw is None:
        return _document("unavailable", source, "Policy document not saved.")
    try:
        policy = parse_policy(raw)
        for row in policy["Statement"]:
            if not (row.get("Action") or row.get("NotAction")) or not (
                row.get("Resource") or row.get("NotResource")
            ):
                raise PolicyError("Identity policy statement lacks actions or resources.")
    except PolicyError as exc:
        return _document("malformed", source, str(exc))
    return _document("readable", source)


def _local_document(policy):
    versions = policy.get("PolicyVersionList")
    if versions is None:
        return _document("unavailable", AUTH, "Policy versions not saved.")
    if not isinstance(versions, (list, tuple)) or any(
        not isinstance(version, Mapping) for version in versions
    ):
        return _document("malformed", AUTH, "Malformed policy version list.")
    default_id = policy.get("DefaultVersionId")
    defaults = [
        version
        for version in versions
        if version.get("IsDefaultVersion") is True
        or (isinstance(default_id, str) and version.get("VersionId") == default_id)
    ]
    if not defaults:
        return _document("unavailable", AUTH, "Default policy version not saved.")
    if len(defaults) != 1 or (
        default_id is not None and defaults[0].get("VersionId") != default_id
    ):
        return _document("malformed", AUTH, "Inconsistent default policy version.")
    return _document_status(defaults[0].get("Document"), AUTH)


def _policy_index(rows):
    by_arn = defaultdict(list)
    for row in rows:
        arn = row.get("Arn") if isinstance(row, Mapping) else None
        if isinstance(arn, str):
            by_arn[arn].append(row)
    return by_arn


def _entities(data, kind, gaps):
    field = kind.title()
    section = f"{field}DetailList"
    try:
        rows = iter_entities(data, [(section, f"{field}Name", kind)])
    except TypeError:
        gaps.append(f"Missing or malformed {section}.")
        return {}
    named = defaultdict(list)
    for row in rows:
        if row.readable:
            named[row.name].append(row.entity)
        else:
            gaps.append(f"Malformed {section} entry at position {row.position + 1}.")
    for name, records in named.items():
        if len(records) > 1:
            gaps.append(f"Duplicate {kind} in {section}: {name}.")
    return {name: records[0] for name, records in named.items() if len(records) == 1}


def _list(entity, owner, field, gaps):
    if (rows := entity_list(entity, field)) is not None:
        return rows
    gaps.append(f"Malformed {field} for {owner}; expected a list.")
    return ()


def _owner_policies(entity, kind, name, gaps, managed_document):
    owner = f"{kind}/{name}"
    for field, is_managed in (
        ("AttachedManagedPolicies", True),
        (f"{kind.title()}PolicyList", False),
    ):
        for position, row in enumerate(_list(entity, owner, field, gaps), 1):
            key = "PolicyArn" if is_managed else "PolicyName"
            policy = row.get(key) if isinstance(row, Mapping) else None
            if not isinstance(policy, str) or not policy.strip():
                gaps.append(f"Missing or malformed {key} in {field} for {owner} at {position}.")
                continue
            if is_managed:
                match = _POLICY_ARN.fullmatch(policy)
                if match is None:
                    gaps.append(f"Malformed PolicyArn in {field} for {owner} at {position}.")
                    continue
                document = managed_document(policy, match[1] == "aws")
            else:
                document = _document_status(row.get("PolicyDocument"), AUTH)
            yield {
                "policy_kind": "managed" if is_managed else "inline",
                "policy": policy,
                "assignment_evidence": AUTH,
                "document": document,
            }


def policy_assignments(entries: Mapping[str, EvidenceEntry]) -> dict:
    """Keep positive assignments even if other identities or document bodies are unreadable."""
    authorization = entries.get(AUTH)
    keys = {AUTH} if authorization is not None else set()
    gaps, assignments = [], []
    coverage = "unavailable"
    if reason := _entry_gap(authorization):
        gaps.append(f"{AUTH}: {reason}")
    elif not isinstance(authorization.data, Mapping):
        gaps.append(f"{AUTH}: malformed authorization details; expected an object.")
    else:
        assignments = _assignments(authorization.data, entries.get(MANAGED), gaps, keys)
        coverage = "partial" if gaps else "complete"
    observation = "unknown"
    if assignments:
        observation = "assignments observed"
    elif coverage == "complete":
        observation = "no assignments observed"
    return {
        "scope": (
            "Saved IAM user and role policy assignments only; "
            "effective permissions are not evaluated."
        ),
        "assignment_coverage": coverage,
        "assignment_observation": observation,
        "assignment_gaps": gaps,
        "assignments": assignments,
        "evidence_keys": sorted(keys),
    }


def _assignments(data, managed, gaps, keys):
    @cache
    def document_index(source):
        if source == AUTH:
            rows = data.get("Policies")
            if rows is None:
                return None, _document("unavailable", AUTH, "Policies inventory not saved.")
        else:
            if managed is not None:
                keys.add(MANAGED)
            cited = MANAGED if managed is not None else None
            if reason := _entry_gap(managed):
                return None, _document("unavailable", cited, reason)
            rows = managed.data
        if not isinstance(rows, (list, tuple)):
            return None, _document("malformed", source, "Malformed managed policy inventory.")
        return _policy_index(rows), None

    @cache
    def managed_document(arn, aws_managed):
        source = MANAGED if aws_managed else AUTH
        index, problem = document_index(source)
        if problem is not None:
            return problem
        policies = index.get(arn, ())
        if not policies:
            return _document("unavailable", source, "Policy document not found in saved inventory.")
        if len(policies) != 1:
            return _document("malformed", source, "Duplicate policy records for this ARN.")
        policy = policies[0]
        if aws_managed:
            return _document_status(policy.get("Document"), MANAGED)
        return _local_document(policy)

    groups = _entities(data, "group", gaps)

    @cache
    def group_policies(name):
        return tuple(_owner_policies(groups[name], "group", name, gaps, managed_document))

    assignments = []
    for kind, route in (("user", "direct"), ("role", "role")):
        for name, entity in _entities(data, kind, gaps).items():
            identity = {"identity_kind": kind, "identity": name}
            if isinstance(arn := entity.get("Arn"), str) and arn:
                identity["identity_arn"] = arn
            for policy in _owner_policies(entity, kind, name, gaps, managed_document):
                assignments.append({**identity, "route": route, **policy})
            if kind != "user":
                continue
            for group in _list(entity, f"user/{name}", "GroupList", gaps):
                if not isinstance(group, str) or not group.strip():
                    gaps.append(f"Malformed GroupList entry for user/{name}.")
                elif group not in groups:
                    gaps.append(f"Group {group} for user/{name} is missing or ambiguous.")
                else:
                    for policy in group_policies(group):
                        assignments.append(
                            {**identity, "route": "group", "via_group": group, **policy}
                        )
    return assignments
