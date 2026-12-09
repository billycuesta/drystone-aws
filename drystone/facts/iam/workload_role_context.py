"""Link 5.7 to saved declared observations; do not derive an authorization result."""

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.administrative_permissions import administrative_permissions
from drystone.facts.iam.broad_permissions_fact import broad_permissions
from drystone.facts.iam.iam_entities import entity_list
from drystone.facts.iam.permissions_limits import ORG, SCPS, permissions_limits
from drystone.facts.iam.policy_assignments import AUTH, MANAGED, policy_assignments
from drystone.facts.iam.workload_roles import (
    _IAM_PATH_AND_NAME,
    _ROLE_ARN,
    _ROLE_ID,
    _identifier,
    _scoped_arn,
)

_POLICY_ARN = re.compile(
    r"arn:(?P<partition>[a-z-]+):iam::(?P<account>aws|[0-9]{12}):policy/" + _IAM_PATH_AND_NAME
)
_INLINE_NAME = re.compile(r"[A-Za-z0-9_+=,.@-]{1,128}")


def _verified_owners(auth: EvidenceEntry | None, arns: set[str], scope: tuple[str, str]) -> dict:
    if (
        auth is None
        or auth.status is not CollectionStatus.collected
        or "iam:GetAccountAuthorizationDetails" not in auth.api_calls
        or not isinstance(auth.data, Mapping)
        or not isinstance(rows := auth.data.get("RoleDetailList"), (list, tuple))
    ):
        return {}
    fields = ("Arn", "RoleId", "RoleName")
    rows = [row for row in rows if isinstance(row, Mapping)]
    counts = Counter(
        (key, row[key]) for row in rows for key in fields if isinstance(row.get(key), str)
    )
    owners = {}
    for row in rows:
        arn = _scoped_arn(_ROLE_ARN, row.get("Arn"), scope)
        if not arn or arn not in arns or row.get("RoleName") != arn.rsplit("/", 1)[-1]:
            continue
        # Exact ARN proves declared ownership; unlike profile resolution, RoleId is
        # corroborating evidence here, not a required link. Reject contradictions if present.
        if "RoleId" in row and not _identifier(_ROLE_ID, row["RoleId"]):
            continue
        if all(counts[key, row[key]] == 1 for key in fields if key in row):
            owners[arn] = row
    return owners


def _policy_in_scope(arn, scope):
    if _identifier(_POLICY_ARN, arn):
        match = _POLICY_ARN.fullmatch(arn)
        return match["partition"] == scope[0] and match["account"] in ("aws", scope[1])
    return False


def _valid_attachment(row, scope):
    return (
        bool(_identifier(_INLINE_NAME, row["policy"]))
        if row["policy_kind"] == "inline"
        else _policy_in_scope(row["policy"], scope)
    )


def _attached_policy_rows(rows, attached):
    if not isinstance(rows, (list, tuple)):
        return rows  # Preserve malformed or missing-source diagnostics in 5.3.
    return tuple(
        row
        for row in rows
        if isinstance(row, Mapping) and isinstance(arn := row.get("Arn"), str) and arn in attached
    )


def _broad_observations(entries, assignments):
    attached = {
        row["policy"]
        for rows in assignments.values()
        for row in rows
        if row["policy_kind"] == "managed"
    }
    auth = entries[AUTH]
    data = {**auth.data, "Policies": _attached_policy_rows(auth.data.get("Policies"), attached)}
    scope = {AUTH: auth.model_copy(update={"data": data})}
    if (managed := entries.get(MANAGED)) is not None:
        scope[MANAGED] = managed.model_copy(
            update={"data": _attached_policy_rows(managed.data, attached)}
        )
    return broad_permissions(scope)["policies"]


def _account_limits(limits, sourced, account_id):
    scps = limits["service_control_policies"]
    sources = sourced(organization=ORG, scp_chain=SCPS)
    common = {
        "point": "5.8",
        "observation": "account_scp_context",
        "account_id": account_id,
        "applicability": scps["applicability"],
        "coverage": scps["coverage"],
        "sources": sources,
    }
    yield {**common, "account_context": scps["account_context"]}
    if scps["applicability"] == "applicable":
        for policy in scps["policies"]:
            yield {
                **common,
                "policy_id": policy["policy_id"],
                "target_id": policy["target_id"],
                "document_status": policy["document"]["status"],
            }


def declared_role_context(
    role_arns: Iterable[str],
    verified: Mapping[str, tuple[EvidenceEntry, str]],
    *,
    account_id: str,
    partition: str,
) -> Iterator[dict]:
    """Project the existing IAM facts onto exact, unambiguous role and policy links.

    The caller selects independently verified global captures. The IAM facts see
    only verified role owners so 5.3's inline owner labels are unambiguous within
    that source. Managed observations additionally require a 5.2 attachment ARN.
    """
    arns = set(role_arns)
    if not arns:
        return
    scope = (partition, account_id)
    entries = {key: entry for key, (entry, _) in verified.items()}
    owners = _verified_owners(entries.get(AUTH), arns, scope)

    source_refs = {
        key: {
            "key": key,
            "region": entry.region,
            "snapshot": snapshot,
            "collected_at": entry.collected_at.isoformat(),
        }
        for key, (entry, snapshot) in verified.items()
    }

    def sourced(**purposes):
        return {
            purpose: source_refs[key] for purpose, key in purposes.items() if key in source_refs
        }

    if owners:
        auth = entries[AUTH]
        entries[AUTH] = auth.model_copy(
            update={
                "data": {
                    **auth.data,
                    "RoleDetailList": tuple(owners.values()),
                    "UserDetailList": (),
                    "GroupDetailList": (),
                }
            }
        )
    else:
        entries.pop(AUTH, None)
    limits = permissions_limits(entries, account_id=account_id)
    boundaries = {
        row["identity_arn"]: row for row in limits["permissions_boundaries"]["identities"]
    }
    assignments = defaultdict(list)
    grants = defaultdict(list)
    inline, managed = {}, {}
    if owners:
        for row in policy_assignments(entries)["assignments"]:
            if _valid_attachment(row, scope):
                assignments[row["identity_arn"]].append(row)
        for row in administrative_permissions(entries, account_id=account_id)["identities"]:
            grants[row["identity_arn"]].extend(row["administrative_grants"])
        # The owner label refers to a unique record in the projected authorization source.
        inline_owners = {f"role/{role['RoleName']}": arn for arn, role in owners.items()}
        for row in _broad_observations(entries, assignments):
            if row["kind"] == "inline":
                inline[inline_owners[row["owner"]], row["policy"]] = row
            else:
                managed[row["policy"]] = row

    for arn in sorted(arns):
        context = {"observation": "role_context", "role_arn": arn}
        if arn not in owners:
            yield {
                **context,
                "context": "unavailable",
                "reason": "No unique verified IAM entry for this role ARN.",
            }
            continue
        rows = assignments[arn]
        counts = Counter((r["policy_kind"], r["policy"]) for r in rows)
        attached = {
            (r["policy_kind"], r["policy"]): r
            for r in rows
            if counts[r["policy_kind"], r["policy"]] == 1
        }
        role = owners[arn]
        lists = [
            entity_list(role, field) for field in ("RolePolicyList", "AttachedManagedPolicies")
        ]
        complete = all(items is not None for items in lists) and len(attached) == sum(
            len(items or ()) for items in lists
        )
        yield {
            **context,
            "context": "verified_role",
            "assignment_coverage": "complete" if complete else "partial or unknown",
            "assignment_observation": (
                "assignments observed"
                if attached
                else ("no assignments observed" if complete else "unknown")
            ),
            "sources": sourced(role=AUTH),
        }
        for (kind, policy), assignment in attached.items():
            doc = assignment["document"]
            common = {"role_arn": arn, "policy_kind": kind, "policy": policy}
            yield {
                **common,
                "point": "5.2",
                "document_status": doc["status"],
                "sources": sourced(assignment=AUTH, policy_document=doc.get("evidence_key")),
            }
            broad = inline.get((arn, policy)) if kind == "inline" else managed.get(policy)
            if broad:
                yield {
                    **common,
                    "point": "5.3",
                    "document_status": broad["document_status"],
                    "scope_observation": broad["scope_observation"],
                    "sources": sourced(assignment=AUTH, policy_document=broad["evidence_key"]),
                }
        for grant in grants[arn]:
            if (grant["policy_kind"], grant["policy"]) in attached:
                statement = {"statement": grant["statement"]} if "statement" in grant else {}
                yield {
                    "role_arn": arn,
                    "point": "5.1",
                    "policy_kind": grant["policy_kind"],
                    "policy": grant["policy"],
                    "observation": grant["observation"],
                    **statement,
                    "sources": sourced(
                        assignment=AUTH, policy_document=grant["document"].get("evidence_key")
                    ),
                }
        boundary = boundaries[arn]
        limit = {"role_arn": arn, "point": "5.8", "observation": "permissions_boundary"}
        policy = boundary.get("policy_arn")
        if _policy_in_scope(policy, scope):
            doc = boundary["document"]
            yield {
                **limit,
                "attachment": boundary["attachment"],
                "policy_arn": policy,
                "document_status": doc["status"],
                "sources": sourced(
                    boundary_attachment=AUTH, boundary_document=doc.get("evidence_key")
                ),
            }
        else:
            yield {
                **limit,
                "attachment": boundary["attachment"] if policy is None else "unknown",
                "sources": sourced(boundary_attachment=AUTH),
            }
    if any(_scoped_arn(_ROLE_ARN, arn, scope) for arn in arns):
        yield from _account_limits(limits, sourced, account_id)
