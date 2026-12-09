"""Describe wildcard and exclusion syntax in saved IAM identity policy documents."""

import re
from collections import defaultdict
from collections.abc import Collection, Mapping

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.conditions import ConditionMode, evaluate_condition
from drystone.facts.iam.decision import DecisionStatus
from drystone.facts.iam.iam_entities import entity_list, iter_entities
from drystone.facts.iam.policy import PolicyError, parse_policy
from drystone.facts.iam.policy_documents import AWS_MANAGED_MARKER

FACT = "drystone.facts.iam.broad_permissions_fact:broad_permissions"
AUTH = "iam/authorization_details"
MANAGED = "iam/managed_policy_documents"
EVIDENCE_KEYS = (AUTH, MANAGED)
_ACTION_PATTERN = re.compile(r"[A-Za-z0-9*?-]+:[A-Za-z0-9*?]+")
_POLICY_VARIABLE = re.compile(r"\$\{[^}]*\}")


def _collection_gap(entry, *, unverified):
    if unverified:
        return "Saved source could not be verified."
    if entry is None:
        return "Evidence not collected."
    if entry.status is not CollectionStatus.collected:
        return f"Evidence unavailable: {entry.status.value}."
    return None


def _gap(gaps, key, reason):
    gaps.append({"evidence_key": key, "reason": reason})


def _plain_json(value):
    # Saved evidence freezes nested objects and arrays; facts must be JSON-serializable.
    if isinstance(value, Mapping):
        return {key: _plain_json(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain_json(item) for item in value]
    return value


def _axis(statement, field):
    selected = field if field in statement else f"Not{field}"
    values = statement.get(selected)
    if not values or any(not value.strip() for value in values):
        raise PolicyError(f"Expected non-empty {field} or Not{field} values.")
    if field == "Action" and any(
        value != "*" and not _ACTION_PATTERN.fullmatch(value) for value in values
    ):
        raise PolicyError(f"Malformed {selected} pattern.")
    if field == "Resource" and any(
        value != "*" and not value.startswith("arn:") for value in values
    ):
        raise PolicyError(f"Expected ARN patterns or * in {selected}.")
    wildcards = []
    # Wildcards inside a variable expression (including ${*} and ${?}) are not globs.
    # Excluded patterns name what the statement omits, not positive wildcard scope.
    if selected == field:
        for value in values:
            literal = _POLICY_VARIABLE.sub("", value)
            if "*" in literal or "?" in literal:
                wildcards.append(value)
    return {"field": selected, "values": values, "wildcards": wildcards}


def _statement(statement, number):
    if "Principal" in statement or "NotPrincipal" in statement:
        raise PolicyError("Principal and NotPrincipal are not expected in an identity policy.")
    actions, resources = _axis(statement, "Action"), _axis(statement, "Resource")
    row = {"statement": number, "action_scope": actions, "resource_scope": resources}
    if isinstance(sid := statement.get("Sid"), str) and sid:
        row["sid"] = sid
    if any("${" in value for value in resources["values"]):
        row["scope_gap"] = "Policy variable expressions in resource scope are not resolved."
    elif any(value != "*" and value.count(":") < 5 for value in resources["values"]):
        row["scope_gap"] = "Incomplete resource ARNs are not expanded."
    if "Condition" in statement:
        condition = statement["Condition"]
        if any(not isinstance(keys, Mapping) for keys in condition.values()):
            raise PolicyError("Condition operators must map context keys to values.")
        row["condition"] = _plain_json(condition)
        # Only surface parser/evaluator limitations; never use the posture result to
        # assert that a request matches, or to discount an observed Allow or Deny.
        diagnostic = evaluate_condition(condition, mode=ConditionMode.POSTURE)
        if diagnostic.status is DecisionStatus.UNKNOWN:
            row["condition_gap"] = diagnostic.reason or "Condition is not supported."
    return row


def _observation(allows):
    axes = [row[axis] for row in allows for axis in ("action_scope", "resource_scope")]
    if any(axis["wildcards"] for axis in axes):
        return "wildcard"
    if any("scope_gap" in row or "condition_gap" in row for row in allows):
        return "unknown"
    if any(axis["field"].startswith("Not") for axis in axes):
        return "exclusions"
    return "scoped" if allows else "no Allow statements"


def _unknown(identity, status, reason):
    return {**identity, "document_status": status, "scope_observation": "unknown", "reason": reason}


def _policy(identity, document):
    if document is None:
        return _unknown(identity, "unavailable", "Policy document not saved.")
    allows, denies = [], []
    try:
        for num, statement in enumerate(parse_policy(document)["Statement"], 1):
            try:
                row = _statement(statement, num)
            except PolicyError as exc:
                raise PolicyError(f"Statement {num}: {exc}") from exc
            (allows if statement["Effect"] == "Allow" else denies).append(row)
    except PolicyError as exc:
        return _unknown(identity, "malformed", str(exc))
    return {
        **identity,
        "document_status": "readable",
        "scope_observation": _observation(allows),
        "allows": allows,
        "denies": denies,
    }


def _local_policy(identity, policy):
    versions = policy.get("PolicyVersionList")
    if versions is None:
        return _unknown(identity, "unavailable", "Policy versions not saved.")
    if not isinstance(versions, (tuple, list)) or any(
        not isinstance(version, Mapping) for version in versions
    ):
        return _unknown(identity, "malformed", "Malformed PolicyVersionList.")
    default_id = policy.get("DefaultVersionId")
    if default_id is not None and (not isinstance(default_id, str) or not default_id.strip()):
        return _unknown(identity, "malformed", "Malformed DefaultVersionId.")
    defaults = [
        version
        for version in versions
        if version.get("IsDefaultVersion") is True
        or (default_id is not None and version.get("VersionId") == default_id)
    ]
    if not defaults:
        return _unknown(identity, "unavailable", "Default policy version not saved.")
    version = defaults[0]
    if len(defaults) > 1 or (
        default_id is not None
        and (version.get("VersionId") != default_id or version.get("IsDefaultVersion") is False)
    ):
        return _unknown(identity, "malformed", "Inconsistent default policy version.")
    return _policy(identity, version.get("Document"))


def _managed_index(rows, key, gaps):
    by_arn = defaultdict(list)
    for position, row in enumerate(rows, 1):
        arn = row.get("Arn") if isinstance(row, Mapping) else None
        if not isinstance(arn, str) or not arn.strip():
            _gap(gaps, key, f"Managed policy record {position} has no readable ARN.")
        elif (AWS_MANAGED_MARKER in arn) != (key == MANAGED):
            _gap(gaps, key, f"Unexpected managed policy ARN in record {position}.")
        else:
            by_arn[arn].append(row)
    return by_arn


def _managed_policies(rows, attached, key, source, problem, gaps):
    index = _managed_index(rows, key, gaps)
    for arn in sorted(index.keys() | attached):
        identity = {
            "policy": arn,
            "kind": "AWS managed" if key == MANAGED else "customer managed",
            "evidence_key": source,
        }
        records = index.get(arn, ())
        if not records:
            # The referenced ARN was observed in AUTH, even if its body was never saved.
            yield _unknown(
                {**identity, "attachment_evidence_key": AUTH},
                problem[0] if problem else "unavailable",
                problem[1] if problem else "Policy document not found in saved inventory.",
            )
        elif len(records) > 1:
            yield _unknown(identity, "malformed", "Duplicate saved policy records for this ARN.")
        elif key == AUTH:
            yield _local_policy(identity, records[0])
        else:
            yield _policy(identity, records[0].get("Document"))


def _inline_and_attachments(data, gaps):
    inline, attached = [], set()
    for kind in ("user", "group", "role"):
        title = kind.title()
        section = f"{title}DetailList"
        try:
            entities = iter_entities(data, ((section, f"{title}Name", kind),))
        except TypeError as exc:
            _gap(gaps, AUTH, str(exc))
            continue
        for row in entities:
            if not row.readable:
                _gap(gaps, AUTH, f"Malformed entity in {section} at position {row.position + 1}.")
                continue
            inline_field = f"{title}PolicyList"
            for field in (inline_field, "AttachedManagedPolicies"):
                records = entity_list(row.entity, field)
                if records is None:
                    _gap(gaps, AUTH, f"Malformed {field} for {row.resource_id}.")
                    continue
                label = "PolicyName" if field == inline_field else "PolicyArn"
                for pos, record in enumerate(records, 1):
                    name = record.get(label) if isinstance(record, Mapping) else None
                    if not isinstance(name, str) or not name.strip():
                        _gap(
                            gaps, AUTH, f"Malformed {label} in {row.resource_id}/{field} at {pos}."
                        )
                    elif field == inline_field:
                        inline.append(
                            _policy(
                                {
                                    "policy": name,
                                    "kind": "inline",
                                    "owner": row.resource_id,
                                    "evidence_key": AUTH,
                                },
                                record.get("PolicyDocument"),
                            )
                        )
                    else:
                        attached.add(name)
    return inline, attached


def _inventory(rows, *, missing, malformed):
    if rows is None:
        return (), ("unavailable", missing)
    if not isinstance(rows, (tuple, list)):
        return (), ("malformed", malformed)
    return rows, None


def broad_permissions(
    entries: Mapping[str, EvidenceEntry], *, unverified_sources: Collection[str] = ()
) -> dict:
    """Inspect the saved statements; do not evaluate requests or combine policy layers."""
    sources = [key for key in EVIDENCE_KEYS if key in entries and key not in unverified_sources]
    authorization, managed = (entries.get(key) if key in sources else None for key in EVIDENCE_KEYS)
    policies, gaps, attached = [], [], set()
    if reason := _collection_gap(authorization, unverified=AUTH in unverified_sources):
        _gap(gaps, AUTH, reason)
    elif not isinstance(authorization.data, Mapping):
        _gap(gaps, AUTH, "Saved authorization details are malformed; expected an object.")
    else:
        policies, attached = _inline_and_attachments(authorization.data, gaps)
        local, problem = _inventory(
            authorization.data.get("Policies"),
            missing="Policies inventory not saved.",
            malformed="Malformed Policies inventory; expected a list.",
        )
        if problem:
            _gap(gaps, AUTH, problem[1])
        policies.extend(
            _managed_policies(
                local,
                {arn for arn in attached if AWS_MANAGED_MARKER not in arn},
                AUTH,
                AUTH,
                problem,
                gaps,
            )
        )

    aws_attached = {arn for arn in attached if AWS_MANAGED_MARKER in arn}
    if managed is not None or aws_attached or MANAGED in unverified_sources:
        if reason := _collection_gap(managed, unverified=MANAGED in unverified_sources):
            aws, problem = (), ("unavailable", reason)
        else:
            aws, problem = _inventory(
                managed.data,
                missing="Managed policy inventory not saved.",
                malformed="Malformed AWS-managed policy inventory; expected a list.",
            )
        if problem:
            _gap(gaps, MANAGED, problem[1])
        policies.extend(
            _managed_policies(
                aws, aws_attached, MANAGED, MANAGED if managed is not None else None, problem, gaps
            )
        )

    readable = any(row["document_status"] == "readable" for row in policies)
    has_gap = gaps or any(
        row["document_status"] != "readable"
        or any(
            "condition_gap" in stmt or "scope_gap" in stmt for stmt in row["allows"] + row["denies"]
        )
        for row in policies
    )
    return {
        "scope": (
            "Saved IAM identity policy documents only; effective permissions are not evaluated. "
            "Wildcards describe scope, not a least privilege judgment. Conditions, exclusions "
            "and Deny statements are shown as written, not applied. Managed policy documents "
            "do not establish attachment or use. Boundaries and SCPs are reviewed separately "
            "at 5.8; session, resource and other policy layers are not evaluated here."
        ),
        "coverage": ("partial" if readable else "unavailable") if has_gap else "complete",
        "coverage_gaps": gaps,
        "policies": policies,
        "evidence_keys": sources,
    }
