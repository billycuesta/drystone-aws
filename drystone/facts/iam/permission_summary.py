"""Index and count saved Permissions observations without evaluating access."""

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from drystone.facts.iam.administrative_permissions import _EFFECTIVE_LIMIT
from drystone.facts.iam.data_access_permissions import ACTIONS_BY_FAMILY as DATA_FAMILIES
from drystone.facts.iam.policy_assignments import AUTH, _entities, _entry_gap, policy_assignments
from drystone.facts.iam.security_control_permissions import _ACTIONS_BY_FAMILY
from drystone.facts.iam.statement_index import assignment_policy_key, statement_assignee

PRIMARY_ROWS = {
    "5.1": "identities",
    "5.2": "assignments",
    "5.3": "policies",
    "5.4": "assignments",
    "5.9": "assignments",
    "5.10": "assignments",
}
FAMILIES = {"5.9": _ACTIONS_BY_FAMILY, "5.10": DATA_FAMILIES}
COUNT_LABELS = {"5.1": "grants", "5.2": "assignments"}
COUNT_SCOPE = {
    "5.1": "Grants count saved administrative grant records.",
    "5.2": "Assignments count saved routes, including group routes.",
    "5.3": "Signals count Allow statements with wildcards or exclusions; a shared policy "
    "counts once in policy totals and under each saved assignee.",
    "5.4": "Signals count saved matching Allow statements per assignment.",
    **dict.fromkeys(
        FAMILIES,
        "Signals count saved matching IAM Allow statements per assignment and family; "
        "a statement can count in multiple families.",
    ),
}


def _identity(row):
    return f"{row['identity_kind']}/{row['identity']}"


def _assignment_policy(row):
    owner = f"group/{row['via_group']}" if row["route"] == "group" else _identity(row)
    return row["policy"], owner if row["policy_kind"] == "inline" else ""


def broad_assignee_routes(entries):
    """Index 5.2 routes for the 5.3 presentation, not the broad-permissions review."""
    routes = defaultdict(list)
    for row in policy_assignments(entries)["assignments"]:
        routes[assignment_policy_key(row)].append(statement_assignee(row))
    return routes


def broad_policy_assignees(policy, routes):
    owner = policy.get("owner", "")
    saved = routes.get((policy["policy"], owner), [])
    if owner and not any(_identity(row) == owner for row in saved):
        # In particular, 5.2 records routes through groups but not the group owners.
        kind, _, identity = owner.partition("/")
        return [
            {
                "identity_kind": kind,
                "identity": identity,
                "route": "role" if kind == "role" else "direct",
            },
            *saved,
        ]
    return saved


def _document_gap(row):
    return int(row["document"]["status"] != "readable")


def _assignment_sources(row):
    return {row["assignment_evidence"], row["document"].get("evidence_key")} - {None}


def broad_signal(statement):
    return any(
        axis["wildcards"] or axis["field"].startswith("Not")
        for axis in (statement["action_scope"], statement["resource_scope"])
    )


@dataclass(frozen=True)
class Counts:
    signals: int = 0
    gaps: int = 0


class PermissionSummary:
    """Summary and filter projections of one already-verified item fact."""

    def __init__(self, item_id, fact, entries):
        self.item_id = item_id
        self.fact = fact
        self.primary = fact[PRIMARY_ROWS[item_id]]
        self.count_label = COUNT_LABELS.get(item_id, "signals")
        self.coverage = fact.get("coverage", fact.get("assignment_coverage"))
        self.coverage_gaps = fact.get("coverage_gaps", fact.get("assignment_gaps", []))
        self.identities = {}
        self.policies = defaultdict(list)
        self.by_identity = defaultdict(list)
        self.counts = []
        self.families = Counter(dict.fromkeys(DATA_FAMILIES, 0) if item_id == "5.10" else {})
        self.assignments = defaultdict(list)

        authorization = entries.get(AUTH)
        if not _entry_gap(authorization) and isinstance(authorization.data, Mapping):
            for kind in ("user", "role"):
                for name, row in _entities(authorization.data, kind, []).items():
                    self.identities[f"{kind}/{name}"] = row.get("Arn")
        if item_id == "5.3":
            self.assignees = broad_assignee_routes(entries)
        elif item_id == "5.1":
            for row in policy_assignments(entries)["assignments"]:
                self.assignments[_identity(row)].append(row)
        for index, row in enumerate(self.primary):
            identities, policies, counts = self._describe(row)
            self.counts.append(counts)
            for identity in identities:
                self.identities.setdefault(identity, row.get("identity_arn"))
                self.by_identity[identity].append(index)
            for policy in policies:
                self.policies[policy].append(index)

    def _describe(self, row):
        if self.item_id == "5.3":
            policy = (row["policy"], row.get("owner", ""))
            identities = self._broad_identities(row)
            statements = row.get("allows", []) + row.get("denies", [])
            return (
                identities,
                [policy],
                Counts(
                    sum(map(broad_signal, row.get("allows", []))),
                    int(row["document_status"] != "readable")
                    + sum(
                        int("scope_gap" in stmt) + int("condition_gap" in stmt)
                        for stmt in statements
                    ),
                ),
            )
        identity = _identity(row)
        if self.item_id == "5.1":
            assignments = self.assignments[identity]
            return (
                [identity],
                {_assignment_policy(a) for a in assignments},
                Counts(len(row["administrative_grants"]), sum(map(_document_gap, assignments))),
            )
        if self.item_id in FAMILIES:
            family_counts = {name: len(statements) for name, statements in row["signals"].items()}
            self.families.update(family_counts)
            count = sum(family_counts.values())
        else:
            count = 1 if self.item_id == "5.2" else len(row["signals"])
        return (
            [identity],
            [_assignment_policy(row)],
            Counts(count, _document_gap(row) + len(row.get("statement_gaps", []))),
        )

    def _broad_identities(self, policy):
        return {_identity(row) for row in broad_policy_assignees(policy, self.assignees)}

    def totals(self, indices):
        signals = gaps = 0
        for index in indices:
            signals += self.counts[index].signals
            gaps += self.counts[index].gaps
        return Counts(signals, gaps)

    @property
    def scope(self):
        if self.item_id == "5.1":
            return self.fact["scope"] + " " + _EFFECTIVE_LIMIT
        return self.fact["scope"]

    def filtered(self, *, identity, policy, family, identity_kind=None, administrative_only=False):
        """Return an unknown selector name, or matching rows and their source keys."""
        identities = {
            name
            for name, arn in self.identities.items()
            if identity is None or identity in (name, name.partition("/")[2], arn)
        }
        if identity is not None and not identities:
            return "identity", []
        policies = {key for key in self.policies if policy is None or policy == key[0]}
        if policy is not None and not policies:
            return "policy", []
        if family is not None and family not in FAMILIES.get(self.item_id, {}):
            return "family", []
        if identity_kind is not None and identity_kind not in ("user", "role", "group"):
            return "identity_kind (user, role or group)", []
        if administrative_only and self.item_id != "5.1":
            return "administrative_only (supported on 5.1)", []

        indices = set(range(len(self.primary)))
        if identity_kind is not None:
            indices.intersection_update(
                i for i, row in enumerate(self.primary) if row.get("identity_kind") == identity_kind
            )
        if administrative_only:
            indices.intersection_update(
                i for i, row in enumerate(self.primary) if row.get("administrative_grants")
            )
        if identity is not None:
            indices.intersection_update(i for name in identities for i in self.by_identity[name])
        if policy is not None:
            indices.intersection_update(i for key in policies for i in self.policies[key])
        selected = []
        for index in sorted(indices):
            row = self.primary[index]
            if self.item_id == "5.3":
                keys = {row.get("attachment_evidence_key"), row.get("evidence_key")} - {None}
                if identity is not None:
                    keys.add(AUTH)  # Saved inline ownership or the 5.2 assignment route.
                    row = {
                        **row,
                        "matching_identities": sorted(self._broad_identities(row) & identities),
                    }
            elif self.item_id == "5.1":
                assignments = [
                    a
                    for a in self.assignments[_identity(row)]
                    if policy is None or a["policy"] == policy
                ]
                keys = {key for a in assignments for key in _assignment_sources(a)}
                row = {
                    **{
                        field: row[field]
                        for field in ("identity", "identity_kind", "identity_arn")
                        if field in row
                    },
                    "administrative_grants": [
                        g
                        for g in row["administrative_grants"]
                        if policy is None or g["policy"] == policy
                    ],
                }
                if policy is not None:
                    row["assignments"] = assignments
            else:
                keys = _assignment_sources(row)
                if family is not None:
                    if family not in row["signals"]:
                        continue
                    # No family is established for an unresolved statement.
                    row = {k: v for k, v in row.items() if k != "statement_gaps"}
                    row["signals"] = {family: row["signals"][family]}
            selected.append((row, keys))
        return None, selected

    def filtered_statement_index(self, selected, family):
        """Resolve statement references with assignees drawn only from the selected rows."""
        assignees = defaultdict(lambda: defaultdict(list))
        for row, _ in selected:
            numbers = {number for refs in row["signals"].values() for number in refs}
            if numbers:
                policy = assignees[assignment_policy_key(row)]
                assignee = statement_assignee(row)
                for number in numbers:
                    policy[number].append(assignee)
        policies = []
        for policy in self.fact["matching_statements"]:
            if not (refs := assignees.get((policy["policy"], policy.get("owner", "")))):
                continue
            statements = [
                {
                    **statement,
                    "families": [family] if family is not None else statement["families"],
                    "assignees": refs[statement["statement"]],
                }
                for statement in policy["statements"]
                if statement["statement"] in refs
            ]
            policies.append({**policy, "statements": statements})
        return {
            "assignments": [row for row, _ in selected],
            "matching_statements": policies,
            "evidence_keys": sorted({key for _, keys in selected for key in keys}),
        }
