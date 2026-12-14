"""Review saved trail destinations, resource policy declarations and restrictions."""

import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.audit.s3_destination_archive import (
    OBJECT_LOCK,
    TRAIL_BUCKETS_KEY,
    VERSIONING,
    bucket_name,
    bucket_region,
    project_read,
)
from drystone.collect.aws.cloudtrail import TRAIL_DESCRIPTIONS_KEY
from drystone.facts.iam.broad_permissions_fact import _plain_json
from drystone.facts.iam.policy import PolicyError, parse_policy
from drystone.facts.iam.privilege_change import statement_scope
from drystone.facts.iam.security_control_permissions import control_families
from drystone.project.snapshots import RegionalCaptureEvidence

KEY_POLICIES = "kms/key_policies"
EVIDENCE_KEYS = (TRAIL_DESCRIPTIONS_KEY, TRAIL_BUCKETS_KEY, KEY_POLICIES)
_READ_STATES = {
    "readable",
    "missing",
    "malformed",
    "denied",
    "not readable from the audited account",
}
_PRINCIPAL_FIELDS = ("Principal", "NotPrincipal")
_IDENTIFIER = re.compile(r"[A-Za-z0-9:/_.-]{1,512}")
_KEY_ARN = re.compile(
    r"arn:(aws[a-z0-9-]*):kms:([a-z0-9-]+):([0-9]{12}):(key|alias)/([A-Za-z0-9/_-]{1,256})"
)


@dataclass(frozen=True)
class TrailDestinationSources:
    trails: tuple[RegionalCaptureEvidence, ...]
    buckets: RegionalCaptureEvidence | None
    keys: tuple[RegionalCaptureEvidence, ...]
    reason: str | None = None


class TrailDestinationCitation(str):
    """An inline source emitted by this fact, distinct from saved policy text."""


def _status(status):
    if not isinstance(status, str):
        return "malformed"
    return {
        "collected": "readable",
        "not_collected": "missing",
        "not_found": "missing",
        "access_denied": "denied",
        "parse_error": "malformed",
        "unverified_source": "unverified source",
        "error": "unavailable",
        "service_disabled": "unavailable",
    }.get(status, "malformed")


def _rows(capture):
    if capture is None:
        return "missing", ()
    status = _status(capture.status)
    if status != "readable":
        return status, ()
    data = capture.entry.data if capture.entry else None
    return (status, data) if isinstance(data, (tuple, list)) else ("malformed", ())


def _source(capture, key):
    if capture is None or capture.snapshot is None:
        return {}
    return {
        "source": TrailDestinationCitation(
            f"[[evidence:{capture.snapshot}/{key}@{capture.region}]]"
        )
    }


def _text(value):
    return value if isinstance(value, str) and _IDENTIFIER.fullmatch(value) else None


def _reference(row, field, parse, *, optional=False):
    if field not in row:
        return None, "missing"
    if row[field] is None:
        return None, "not configured" if optional else "missing"
    if (value := parse(row[field])) is None:
        return None, "malformed"
    return value, "readable"


def _saved_class(value):
    """A saved bucket class stands for a bucket whose name is never kept."""
    return value if value in ("outside_inventory", "unknown") else "malformed"


def _trail_name(row):
    """Another account's trail is joined by its name; its ARN is never saved."""
    name = _text(row.get("TrailName"))
    return f"name:{name}" if name else None


def _trails(captures):
    trails, coverage = {}, []
    for capture in captures:
        status, rows = _rows(capture)
        origin = _source(capture, TRAIL_DESCRIPTIONS_KEY)
        for row in rows:
            if not isinstance(row, Mapping) or not (
                trail := _text(row.get("TrailARN")) or _trail_name(row)
            ):
                status = "malformed"
                continue
            if "S3BucketClass" in row:
                bucket, bucket_status = None, _saved_class(row["S3BucketClass"])
            else:
                bucket, bucket_status = _reference(row, "S3BucketName", bucket_name)
            if "KmsKeyId" not in row and row.get("KmsKeyInAccount") is False:
                key, key_status = None, "outside_account"
            else:
                key, key_status = _reference(row, "KmsKeyId", _text, optional=True)
            # DescribeTrails returns shadow copies; retain distinct observations, not duplicates.
            trails.setdefault(
                (trail, bucket, key, bucket_status, key_status),
                {
                    "trail": trail,
                    "bucket": bucket,
                    "key": key,
                    "bucket_status": bucket_status,
                    "key_status": key_status,
                    **origin,
                },
            )
        coverage.append({"region": capture.region, "status": status, **origin})
    return list(trails.values()), coverage


def _index(rows, field):
    result = defaultdict(list)
    for row in rows:
        if isinstance(row, Mapping) and isinstance(row.get(field), str):
            result[row[field]].append(row)
    return result


def _read_status(row, name):
    if name not in row:
        return "missing"
    read = row[name]
    status = read.get("status") if isinstance(read, Mapping) else None
    if status == "verified absence" and name in ("policy", "object_lock"):
        return status
    if not isinstance(status, str) or status not in _READ_STATES:
        return "malformed"
    if status == "readable" and (
        (name == "policy" and not isinstance(read.get("Policy"), Mapping))
        or (name == "object_lock" and not isinstance(read.get("ObjectLockConfiguration"), Mapping))
    ):
        return "malformed"
    return status


def _resource_actions(raw, number):
    # Validate a statement in isolation so a malformed neighbour cannot hide it. Use
    # the normalized form only for validation and matching, not for rendering.
    (parsed,) = parse_policy({"Statement": [raw]})["Statement"]
    scope = statement_scope(parsed, number, "resource policy", extra_fields=_PRINCIPAL_FIELDS)
    principals = [parsed[field] for field in _PRINCIPAL_FIELDS if field in parsed]
    if (
        len(principals) != 1
        or not principals[0]
        or any(
            not values or any(not value.strip() for value in values)
            for values in principals[0].values()
        )
    ):
        raise PolicyError("Expected one non-empty Principal or NotPrincipal selector.")
    if "Sid" in parsed and not isinstance(parsed["Sid"], str):
        raise PolicyError("Expected a string Sid.")
    return scope["action_scope"]


def _policy_review(status, document, source):
    result = {"status": status, "declarations": [], **source}
    if status != "readable":
        return result
    statements = document.get("Statement") if isinstance(document, Mapping) else None
    if isinstance(statements, Mapping):
        statements = (statements,)
    if not isinstance(statements, (list, tuple)) or not statements:
        return {**result, "status": "malformed"}
    gaps = []
    for number, raw in enumerate(statements, 1):
        try:
            actions = _resource_actions(raw, number)
        except PolicyError as exc:
            gaps.append({"statement": number, "status": "malformed", "reason": str(exc)})
            continue
        if actions["field"] == "NotAction":
            gaps.append(
                {
                    "statement": number,
                    "status": "unsupported",
                    "reason": "NotAction exclusions are not expanded.",
                }
            )
        elif control_families(actions["values"]):
            result["declarations"].append(
                {"statement": number, "declaration": _plain_json(raw), **source}
            )
    if gaps:
        states = {gap["status"] for gap in gaps}
        result["status"] = (
            next(iter(states)) if len(gaps) == len(statements) and len(states) == 1 else "partial"
        )
        result["statement_gaps"] = gaps
    return result


def _bucket_restrictions(row, reads, source):
    restrictions = {}
    for name, field in (("versioning", "Status"), ("mfa_delete", "MFADelete")):
        status = reads["versioning"]
        observation = {**source}
        if status == "readable":
            if field not in row["versioning"]:
                status = "not reported"
            else:
                status, fields = project_read(VERSIONING, {field: row["versioning"][field]})
                if status == "readable":
                    observation["value"] = fields[field]
        restrictions[name] = {"status": status, **observation}
    status = reads["object_lock"]
    lock = {**source}
    if status == "readable":
        status, fields = project_read(OBJECT_LOCK, row["object_lock"])
        if status == "readable":
            lock["value"] = fields["ObjectLockConfiguration"]
    restrictions["object_lock"] = {"status": status, **lock}
    return restrictions


def _bucket_review(rows, status, confirmed, source):
    if not rows:
        return {"status": "missing" if status == "readable" else status}
    if len(rows) != 1:
        return {"status": "malformed"}
    row = rows[0]
    location = _read_status(row, "location")
    reads = {"location": location}
    result = {"status": location, "reads": reads}
    if location != "readable":
        return result
    if (region := bucket_region(row.get("region"))) is None:
        return {"status": "malformed", "reads": {"location": "malformed"}}
    result["region"] = region
    if region not in confirmed:
        result["status"] = "outside confirmed regions"
    else:
        reads.update(
            (name, _read_status(row, name)) for name in ("policy", "versioning", "object_lock")
        )
        document = row["policy"]["Policy"] if reads["policy"] == "readable" else None
        result["policy_review"] = _policy_review(reads["policy"], document, source)
        result["restrictions"] = _bucket_restrictions(row, reads, source)
    return result


def _key_policy_review(matches, status, source):
    if not matches:
        return {"status": "missing" if status == "readable" else status}
    if len(matches) != 1:
        return {"status": "malformed"}
    record = matches[0]
    status = _status(record.get("Status"))
    if status != "readable":
        return {"status": status}
    policies = record.get("Policies")
    if not isinstance(policies, (list, tuple)):
        return {"status": "malformed"}
    states, reviews = set(), []
    for policy in policies:
        if not isinstance(policy, Mapping):
            states.add("malformed")
            reviews.append(_policy_review("malformed", None, source))
            continue
        state = _status(policy.get("Status"))
        document = policy.get("Document")
        if state == "readable" and not isinstance(document, Mapping):
            state = "malformed"
        states.add(state)
        review = _policy_review(state, document, source)
        if (name := _text(policy.get("PolicyName"))) is not None:
            review["policy"] = name
        reviews.append(review)
    status = next(iter(states)) if len(states) == 1 else "partial" if states else "missing"
    return {"status": status, "policy_reviews": reviews}


def _key_review(key, by_region, confirmed, account_id, partition):
    match = _KEY_ARN.fullmatch(key)
    if not match:
        if key.startswith("arn:"):
            return {"status": "malformed"}
        return {"status": "missing", "reason": "A scoped key ARN was not saved."}
    where, region, account, kind, key_id = match.groups()
    if (where, account) != (partition, account_id):
        return {"status": "outside the audited account"}
    if region not in confirmed:
        return {"status": "outside confirmed regions"}
    if kind == "alias":
        return {"status": "missing", "reason": "Saved key policies do not resolve aliases."}
    status, records, source = by_region.get(region, ("missing", {}, {}))
    return {**_key_policy_review(records.get(key_id, ()), status, source), **source}


def trail_destinations(sources: TrailDestinationSources, *, account_id, partition):
    trails, coverage = _trails(sources.trails)
    confirmed = {capture.region for capture in sources.trails}
    bucket_status, bucket_rows = _rows(sources.buckets)
    bucket_rows = _index(bucket_rows, "bucket")
    bucket_source = _source(sources.buckets, TRAIL_BUCKETS_KEY)
    by_region = {}
    for capture in sources.keys:
        status, rows = _rows(capture)
        by_region[capture.region] = status, _index(rows, "KeyId"), _source(capture, KEY_POLICIES)

    buckets, keys = {}, {}
    for trail in trails:
        declaration = {"trail_source": trail["source"]}
        if (bucket := trail["bucket"]) and bucket not in buckets:
            buckets[bucket] = {
                "bucket": bucket,
                **_bucket_review(
                    bucket_rows.get(bucket, ()), bucket_status, confirmed, bucket_source
                ),
                **(bucket_source or declaration),
            }
        if (key := trail["key"]) and key not in keys:
            result = _key_review(key, by_region, confirmed, account_id, partition)
            keys[key] = {"key": key, **result, **(declaration if "source" not in result else {})}
    listing = sorted(
        {
            row["BucketListingCode"]
            for capture in sources.trails
            for row in _rows(capture)[1]
            if isinstance(row, Mapping) and isinstance(row.get("BucketListingCode"), str)
        }
    )
    return {
        **({"bucket_listing": listing} if listing else {}),
        "scope": (
            "Resource policy declarations on saved trail buckets and keys include only "
            "statements matching the review vocabulary. Principals are not resolved, "
            "NotAction exclusions are not expanded, and access is not evaluated. "
            "Read coverage describes the saved source; policy review separately describes "
            "whether its statements could be interpreted. Bucket restrictions describe "
            "saved bucket configuration only, not the state or retention of individual objects. "
            "Out-of-scope regions and accounts are declared limitations."
        ),
        **({"reason": sources.reason} if sources.reason else {}),
        "trail_coverage": coverage,
        "trails": trails,
        "buckets": list(buckets.values()),
        "keys": list(keys.values()),
    }
