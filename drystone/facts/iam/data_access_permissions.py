"""Review saved data access signals and independent resource declarations."""

from collections import defaultdict
from collections.abc import Collection, Mapping
from functools import partial

from drystone.audit.data_access_archive import (
    CLUSTER_AUTH_KEY,
    IAM_AUTH,
    INSTANCE_AUTH_KEY,
    PARAMETERS_KEY,
    TABLE_POLICIES_KEY,
)
from drystone.audit.s3_destination_archive import BUCKET_POLICIES_KEY, bucket_region
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.administrative_permissions import _assignment_statements, _SavedDocuments
from drystone.facts.iam.broad_permissions_fact import _plain_json
from drystone.facts.iam.policy import PolicyError
from drystone.facts.iam.privilege_change import (
    _limit_context,
    review_assigned_allows,
    statement_scope,
)
from drystone.facts.iam.statement_index import (
    index_statements,
    matches_actions,
    statement_classifier,
)
from drystone.facts.iam.trail_destinations import _resource_actions
from drystone.project.snapshots import RegionalCaptureEvidence

FACT = "drystone.facts.iam.data_access_permissions:data_access_permissions"
KEYS = "kms/keys"
KEY_POLICIES = "kms/key_policies"
GRANTS = "kms/grants"
SECRETS = "secretsmanager/secrets"
SECRET_POLICIES = "secretsmanager/resource_policies"
_RDS_SOURCES = {
    INSTANCE_AUTH_KEY: ("instance", "DBInstanceIdentifier"),
    CLUSTER_AUTH_KEY: ("cluster", "DBClusterIdentifier"),
}
REGIONAL_KEYS = (
    KEYS,
    KEY_POLICIES,
    GRANTS,
    SECRETS,
    SECRET_POLICIES,
    PARAMETERS_KEY,
    TABLE_POLICIES_KEY,
    *_RDS_SOURCES,
)

SECRET_READS = "secret reads"
DECRYPTION = "decryption"
STORES = "data store reads"
ACTIONS_BY_FAMILY = {
    SECRET_READS: (
        "secretsmanager:GetSecretValue",
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
    ),
    DECRYPTION: ("kms:Decrypt", "kms:ReEncryptFrom"),
    STORES: (
        "s3:GetObject",
        "s3:GetObjectVersion",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:ExportTableToPointInTime",
        "rds-db:connect",
        "rds-data:ExecuteStatement",
    ),
}
_SCOPE = (
    "A data access signal is a saved assigned IAM Allow matching the review vocabulary, not "
    "proof of effective access. Role trust is configuration context only (see 5.5). KMS, "
    "Secrets Manager, S3 and DynamoDB declarations are separate; principals are not resolved "
    "or joined to identity policies. Parameter Store metadata and RDS IAM database authentication "
    "are context only, not evidence that an rds-db:connect signal grants access. Selectors and "
    "conditions are not evaluated. NotAction is shown but "
    "not expanded. Saved 5.8 boundary and account-level SCP context are separate possible "
    "limits, not grants or access verdicts. Verified absence and unreadable evidence differ."
)
_READ_STATES = frozenset({"readable", "verified absence"})
_SAVED_STATES = frozenset(
    {*CollectionStatus, "absent", "not_found", "parse_error", "pending_deletion"}
)


class DataAccessCitation(str):
    """An inline source emitted from a verified regional capture, not saved policy text."""


def _retain_not_action(rows, entries, unverified_sources):
    """Preserve the exclusions behind shared-review gaps without turning them into signals."""
    candidates = [row for row in rows if row["statement_gaps"]]
    if candidates:
        documents = _SavedDocuments(entries, complete_scp_chain=False)
        for row in candidates:
            statements = _assignment_statements(row, documents, unverified_sources)
            for gap in row["statement_gaps"]:
                number = gap["statement"]
                declaration = statements[number - 1]
                if "NotAction" in declaration:
                    gap["declaration"] = _plain_json(declaration)
                    try:
                        gap.update(statement_scope(declaration, number, "identity policy"))
                    except PolicyError:
                        pass  # The shared review already explains the malformed selector.


def _source(key, capture):
    if capture is not None and capture.snapshot is not None:
        return {
            "source": DataAccessCitation(f"[[evidence:{capture.snapshot}/{key}@{capture.region}]]")
        }
    return {}


def _status(record):
    status = record.get("Status") if isinstance(record, Mapping) else None
    if status == "collected":
        return "readable"
    if isinstance(status, str) and status in _SAVED_STATES:
        return status
    return "malformed"


def _capture_data(capture, expected):
    if capture is None:
        return "not_collected", None
    if capture.status != "collected":
        return capture.status, None
    data = capture.entry.data if capture.entry is not None else None
    return ("readable", data) if isinstance(data, expected) else ("malformed", None)


def _index(rows, identifier):
    records, malformed = defaultdict(list), False
    for row in rows:
        name = row.get(identifier) if isinstance(row, Mapping) else None
        if not isinstance(name, str) or not name:
            malformed = True
        else:
            records[name].append(row)
    return records, malformed or any(len(rows) != 1 for rows in records.values())


def _policy_review(record, actions):
    status = _status(record)
    if status != "readable":
        return {"status": status, "declarations": []}
    document = record.get("Document")
    statements = document.get("Statement") if isinstance(document, Mapping) else None
    if isinstance(statements, Mapping):
        statements = (statements,)
    if not isinstance(statements, (list, tuple)) or not statements:
        return {"status": "malformed", "declarations": []}
    declarations, gaps = [], []
    for number, raw in enumerate(statements, 1):
        try:
            scope = _resource_actions(raw, number)
        except PolicyError:
            gaps.append({"statement": number, "reason": "Malformed resource policy statement."})
            continue
        if raw["Effect"] != "Allow":
            continue
        if scope["field"] == "NotAction":
            gaps.append(
                {
                    "statement": number,
                    "reason": "NotAction exclusions are not expanded.",
                    "declaration": _plain_json(raw),
                }
            )
        elif matches_actions(scope["values"], actions):
            declarations.append({"statement": number, "declaration": _plain_json(raw)})
    result = {"status": "partial" if gaps else "readable", "declarations": declarations}
    if gaps:
        result["statement_gaps"] = gaps
    return result


def _key_policies(record, actions=ACTIONS_BY_FAMILY[DECRYPTION]):
    policies = record.get("Policies")
    if not isinstance(policies, (list, tuple)):
        return {"status": "malformed", "policies": []}
    if not policies:
        return {"status": "verified absence", "policies": []}
    reviews = []
    for policy in policies:
        review = _policy_review(policy, actions)
        if isinstance(policy, Mapping) and isinstance(name := policy.get("PolicyName"), str):
            review["policy"] = name
        reviews.append(review)
    return {
        "status": "partial" if any(row["status"] != "readable" for row in reviews) else "readable",
        "policies": reviews,
    }


def _key_grants(record):
    grants = record.get("Grants")
    if not isinstance(grants, (list, tuple)):
        return {"status": "malformed", "declarations": []}
    if not grants:
        return {"status": "verified absence", "declarations": []}
    declarations, gaps = [], []
    fields = (
        "GrantId",
        "Name",
        "Operations",
        "GranteePrincipal",
        "RetiringPrincipal",
        "IssuingAccount",
        "Constraints",
    )
    for number, grant in enumerate(grants, 1):
        operations = grant.get("Operations") if isinstance(grant, Mapping) else None
        if (
            not isinstance(operations, (tuple, list))
            or not operations
            or not all(isinstance(operation, str) and operation for operation in operations)
        ):
            gaps.append(number)
        elif any(f"kms:{operation}" in ACTIONS_BY_FAMILY[DECRYPTION] for operation in operations):
            declarations.append(
                {field: _plain_json(grant[field]) for field in fields if field in grant}
            )
    result = {"status": "partial" if gaps else "readable", "declarations": declarations}
    if gaps:
        result["malformed_grants"] = gaps
    return result


def _secret_policy(record):
    if _status(record) == "absent":
        return {"status": "verified absence", "declarations": []}
    return _policy_review(record, ("secretsmanager:GetSecretValue",))


def _inventory(capture, key, identifier):
    status, data = _capture_data(capture, (list, tuple))
    records, malformed = _index(data or (), identifier)
    return set(records), {"status": "malformed" if malformed else status, **_source(key, capture)}


def _regional_review(region, captures, declarations, context, *, administration=None):
    coverage = {"region": region, "sources": {}}
    statuses = coverage["sources"]
    kms_keys, statuses[KEYS] = _inventory(captures.get(KEYS), KEYS, "KeyId")
    secrets, statuses[SECRETS] = _inventory(captures.get(SECRETS), SECRETS, "ARN")
    for key, group, expected, inventory, review in (
        (
            KEY_POLICIES,
            "kms_key_policies",
            (list, tuple),
            kms_keys,
            _key_policies
            if administration is None
            else partial(_key_policies, actions=administration["kms"]),
        ),
        (GRANTS, "kms_grants", (list, tuple), kms_keys, _key_grants),
        (SECRET_POLICIES, "secrets_manager_policies", Mapping, secrets, _secret_policy),
    ):
        capture = captures.get(key)
        status, data = _capture_data(capture, expected)
        source = _source(key, capture)
        statuses[key] = {"status": status, **source}
        if data is None:
            continue
        if key == SECRET_POLICIES:
            records = {name: [record] for name, record in data.items() if name}
            malformed = len(records) != len(data)
        else:
            records, malformed = _index(data, "KeyId")
        incomplete = malformed
        for name in sorted(inventory | records.keys()):
            candidates = records.get(name, ())
            if not candidates:
                result = {"status": "not_collected"}
            elif len(candidates) != 1:
                result = {"status": "malformed"}
            elif key != SECRET_POLICIES and _status(candidates[0]) != "readable":
                result = {"status": _status(candidates[0])}
            else:
                result = review(candidates[0])
            declarations[group].append({"region": region, "resource": name, **result, **source})
            incomplete |= result["status"] not in _READ_STATES
        if incomplete:
            statuses[key]["status"] = "partial"
    statuses[TABLE_POLICIES_KEY] = _table_policy_review(
        region,
        captures.get(TABLE_POLICIES_KEY),
        declarations["dynamodb_resource_policies"],
        actions=_DYNAMODB_READS if administration is None else administration["dynamodb_table"],
    )
    statuses[PARAMETERS_KEY] = _parameter_context(
        region, captures.get(PARAMETERS_KEY), context["secure_string_parameters"]
    )
    for key, (kind, identifier) in _RDS_SOURCES.items():
        statuses[key] = _rds_context(
            region,
            captures.get(key),
            key,
            kind,
            identifier,
            context["rds_iam_authentication_enabled"],
        )
    return coverage


_DYNAMODB_READS = tuple(
    action for action in ACTIONS_BY_FAMILY[STORES] if action.startswith("dynamodb:")
)


def _table_policy_review(region, capture, declarations, *, actions):
    status, data = _capture_data(capture, Mapping)
    source = _source(TABLE_POLICIES_KEY, capture)
    if data is None:
        return {"status": status, **source}
    incomplete = False
    for arn, row in sorted(data.items()):
        if not arn:
            incomplete = True
            continue
        state = row.get("status") if isinstance(row, Mapping) else None
        if state == "readable" and isinstance(document := row.get("Policy"), Mapping):
            result = _policy_review({"Status": "collected", "Document": document}, actions)
            if result["status"] != state:
                result["read_status"] = state
        else:
            state = state if state in ("unreadable", "verified absence") else "malformed"
            result = {"status": state, "declarations": []}
            if state == "unreadable" and isinstance(code := row.get("error_code"), str):
                result["error_code"] = code
        incomplete |= result.get("read_status", result["status"]) not in _READ_STATES
        declarations.append({"region": region, "resource": arn, **result, **source})
    return {"status": "partial" if incomplete else status, **source}


def _parameter_context(region, capture, parameters):
    status, data = _capture_data(capture, (list, tuple))
    source = _source(PARAMETERS_KEY, capture)
    records, incomplete = _index(data or (), "Name")
    for name, rows in sorted(records.items()):
        if len(rows) != 1 or rows[0].get("Type") not in ("String", "StringList", "SecureString"):
            incomplete = True
        elif rows[0]["Type"] == "SecureString":
            key = rows[0].get("KeyId")
            has_key = isinstance(key, str) and bool(key)
            incomplete |= not has_key
            parameters.append(
                {"region": region, "name": name, **({"key": key} if has_key else {}), **source}
            )
    return {"status": "partial" if incomplete else status, **source}


def _rds_context(region, capture, key, kind, identifier, databases):
    status, data = _capture_data(capture, (list, tuple))
    source = _source(key, capture)
    records, incomplete = _index(data or (), identifier)
    for name, rows in sorted(records.items()):
        if len(rows) != 1 or type(flag := rows[0].get(IAM_AUTH)) is not bool:
            incomplete = True
        elif flag:
            databases.append({"region": region, "kind": kind, "resource": name, **source})
    return {"status": "partial" if incomplete else status, **source}


_OUTSIDE = "outside confirmed regions"
_BUCKET_GAPS = {"denied", "missing", "malformed", "not readable from the audited account"}


def _bucket_policy(row, actions):
    location = row.get("location")
    location_status = location.get("status") if isinstance(location, Mapping) else None
    if location_status != "readable":
        status = (
            location_status
            if isinstance(location_status, str) and location_status in _BUCKET_GAPS
            else "malformed"
        )
    elif bucket_region(row.get("region")) is None:
        status = "malformed"
    elif row.get("status") == _OUTSIDE and "policy" not in row:
        status = _OUTSIDE
    else:
        policy = row.get("policy")
        status = policy.get("status") if isinstance(policy, Mapping) else None
        if status == "readable" and isinstance(document := policy.get("Policy"), Mapping):
            # Keep collection coverage separate from unexpanded NotAction or review gaps.
            result = _policy_review(
                {"Status": "collected", "Document": document},
                actions,
            )
            if result["status"] != status:
                result["read_status"] = status
            return result
        if not isinstance(status, str) or status not in _BUCKET_GAPS | {"verified absence"}:
            status = "malformed"
    return {"status": status, "declarations": []}


def _bucket_review(capture, declarations, *, actions):
    listing, data = _capture_data(capture, (list, tuple))
    source = _source(BUCKET_POLICIES_KEY, capture)
    if data is None:
        return {"status": "gap", "listing": listing, **source}
    records, incomplete = _index(data, "bucket")
    for bucket, rows in sorted(records.items()):
        if len(rows) == 1:
            row = rows[0]
            result = _bucket_policy(row, actions)
            if (region := bucket_region(row.get("region"))) is not None:
                result["region"] = region
        else:
            result = {"status": "malformed", "declarations": []}
        incomplete |= result.get("read_status", result["status"]) not in _READ_STATES | {_OUTSIDE}
        declarations.append({"resource": bucket, **result, **source})
    return {"status": "partial" if incomplete else "complete", "listing": listing, **source}


def _resource_context(sources, *, administration=None):
    by_region = defaultdict(dict)
    for key, captures in (sources or {}).items():
        if key in REGIONAL_KEYS:
            for capture in captures:
                by_region[capture.region][key] = capture
    declarations = {
        "kms_key_policies": [],
        "kms_grants": [],
        "secrets_manager_policies": [],
        "s3_bucket_policies": [],
        "dynamodb_resource_policies": [],
    }
    context = {"secure_string_parameters": [], "rds_iam_authentication_enabled": []}
    coverage = [
        _regional_review(region, captures, declarations, context, administration=administration)
        for region, captures in sorted(by_region.items())
    ]
    s3 = _bucket_review(
        next(iter((sources or {}).get(BUCKET_POLICIES_KEY, ())), None),
        declarations["s3_bucket_policies"],
        actions=("s3:GetObject", "s3:GetObjectVersion")
        if administration is None
        else administration["s3_bucket"],
    )
    return declarations, context, coverage, s3


_FAMILY_SOURCES = {
    SECRET_READS: {
        "Secrets Manager": (SECRETS, SECRET_POLICIES),
        "Parameter Store metadata": (PARAMETERS_KEY,),
    },
    DECRYPTION: {"KMS": (KEYS, KEY_POLICIES, GRANTS)},
    STORES: {
        "DynamoDB resource policy": (TABLE_POLICIES_KEY,),
        "RDS IAM database authentication": tuple(_RDS_SOURCES),
    },
}


def _family_coverage(identity_status, resource_coverage, s3, scope_reason):
    result = {}
    for family, sources in _FAMILY_SOURCES.items():
        reasons = []
        if identity_status != "complete":
            reasons.append(f"Saved assigned IAM policy review is {identity_status}.")
        if not resource_coverage:
            reasons.append(scope_reason or "No confirmed regional evidence for this review.")
        any_reviewed = identity_status != "unavailable"
        for label, keys in sources.items():
            statuses = [row["sources"][key]["status"] for row in resource_coverage for key in keys]
            if any(status != "readable" for status in statuses):
                reasons.append(f"{label} evidence is missing, incomplete or unreadable.")
            any_reviewed |= any(status in {"readable", "partial"} for status in statuses)
        if family == STORES:
            s3_note = (
                "S3 bucket policy coverage is unavailable."
                if s3["status"] == "gap"
                else f"S3 bucket policy coverage is {s3['status']} in confirmed regions."
            )
            if s3["status"] != "complete":
                reasons.append(s3_note)
            any_reviewed |= s3["listing"] == "readable"
        status = ("partial" if any_reviewed else "gap") if reasons else "complete"
        if family == STORES and s3["status"] == "complete":
            reasons.append(s3_note)
        result[family] = {
            "status": status,
            "reason": " ".join(reasons) or "Saved IAM and in-scope resource evidence reviewed.",
        }
    return result


def data_access_permissions(
    entries: Mapping[str, EvidenceEntry],
    *,
    account_id: str | None = None,
    unverified_sources: Collection[str] = (),
    resource_sources: Mapping[str, tuple[RegionalCaptureEvidence, ...]] | None = None,
    resource_scope_reason: str | None = None,
) -> dict:
    """Review saved assigned Allows and report resource declarations without combining them."""
    fact = review_assigned_allows(
        entries,
        account_id=account_id,
        unverified_sources=unverified_sources,
        classify_actions=statement_classifier(ACTIONS_BY_FAMILY),
        observed_label="data access signal observed",
        scope=_SCOPE,
    )
    verified = {key: entry for key, entry in entries.items() if key not in unverified_sources}
    _retain_not_action(fact["assignments"], verified, unverified_sources)
    matching_statements = index_statements(fact["assignments"])
    if "service_control_policies" not in fact:
        context, keys = _limit_context([], verified, None, account_id, unverified_sources)
        fact.update(context, evidence_keys=sorted(keys.union(fact["evidence_keys"])))
    declarations, context, coverage, s3 = _resource_context(resource_sources)
    return {
        **fact,
        "matching_statements": matching_statements,
        "family_coverage": _family_coverage(fact["coverage"], coverage, s3, resource_scope_reason),
        "resource_declarations": declarations,
        "resource_context": context,
        "resource_coverage": [
            {"region": "global", "sources": {BUCKET_POLICIES_KEY: s3}},
            *coverage,
        ],
    }
