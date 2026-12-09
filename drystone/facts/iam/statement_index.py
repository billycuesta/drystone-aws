"""Classify declared action patterns and index the matching assigned statements."""

from collections import defaultdict
from functools import cache

from drystone.facts.iam.actions import action_matches


def matches_actions(patterns, actions):
    return any(action_matches(pattern, action) for pattern in patterns for action in actions)


def statement_classifier(actions_by_family):
    """Use one vocabulary for family tags and matched patterns, caching per review."""

    @cache
    def classify(patterns):
        families, matched = set(), []
        for pattern in patterns:
            pattern_families = {
                family
                for family, actions in actions_by_family.items()
                if matches_actions((pattern,), actions)
            }
            if pattern_families:
                matched.append(pattern)
                families.update(pattern_families)
        if matched:
            return {
                "families": [family for family in actions_by_family if family in families],
                "matched_actions": matched,
                "omitted_actions": len(patterns) - len(matched),
            }
        return None

    return lambda patterns: classify(tuple(patterns))


def assignment_policy_key(row):
    """Use full managed references and qualify inline names by the saved owner."""
    owner = ""
    if row["policy_kind"] == "inline":
        owner = (
            f"group/{row['via_group']}"
            if row["route"] == "group"
            else f"{row['identity_kind']}/{row['identity']}"
        )
    return row["policy"], owner


def statement_assignee(row):
    return {
        key: row[key] for key in ("identity_kind", "identity", "route", "via_group") if key in row
    }


def index_statements(rows):
    """Index each matching statement once and replace row signals with references."""
    policies = {}
    for row in rows:
        grouped = defaultdict(list)
        if row["signals"]:
            policy_key = assignment_policy_key(row)
            if policy_key not in policies:
                policy, owner = policy_key
                policies[policy_key] = {
                    "policy": policy,
                    **({"owner": owner} if owner else {}),
                    "evidence_key": row["document"]["evidence_key"],
                    "statements": {},
                }
            statements = policies[policy_key]["statements"]
            assignee = statement_assignee(row)
            for signal in row["signals"]:
                number = signal["statement"]
                if number not in statements:
                    statements[number] = {
                        **{key: value for key, value in signal.items() if key != "action_scope"},
                        "assignees": [],
                    }
                statements[number]["assignees"].append(assignee)
                for family in signal["families"]:
                    grouped[family].append(number)
        row["signals"] = dict(grouped)
    return [
        {**policy, "statements": list(policy["statements"].values())}
        for policy in policies.values()
    ]
