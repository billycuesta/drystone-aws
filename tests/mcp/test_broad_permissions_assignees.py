"""Read 5.3 assignees and reconcile them with saved 5.2 routes through MCP."""

import json
import re
from collections import defaultdict

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_broad_permissions_fact import (
    AUTH,
    AWS_POLICY,
    FACT,
    LOCAL_POLICY,
    MANAGED,
    REPORT,
    _allow,
)
from tests.mcp.test_data_access_acceptance import _pages
from tests.mcp.test_reading import (
    call_server_tool,
    entry,
    identity_role,
    identity_user,
    make_project,
    save_full_snapshot,
    unalias,
)

DOC = {"Statement": _allow("s3:Get*", REPORT)}
ATTACHMENT = {"PolicyArn": AWS_POLICY}
OWNER_POLICY = {"PolicyName": "Reports", "PolicyDocument": DOC}
TOTALS = "Totals: identities=4 | policies=6 | signals=6 | row gaps=0 | coverage gaps=0"
UNASSIGNED = {
    "en": "Not assigned to users or roles in the verified evidence.",
    "es": "No está asignada a usuarios ni roles en la evidencia verificada.",
}


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts", "read_evidence"):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


def _open(base, language):
    project = make_project(language=language)
    directory = create_project(project, base=base)
    auth = {
        "UserDetailList": [
            identity_user(
                "casey",
                GroupList=["editors"],
                AttachedManagedPolicies=[ATTACHMENT],
                UserPolicyList=[OWNER_POLICY],
            )
        ],
        "RoleDetailList": [
            identity_role(
                "reporter", AttachedManagedPolicies=[ATTACHMENT], RolePolicyList=[OWNER_POLICY]
            )
        ],
        "GroupDetailList": [
            {
                "GroupName": "editors",
                "AttachedManagedPolicies": [ATTACHMENT],
                "GroupPolicyList": [OWNER_POLICY],
            },
            {"GroupName": "empty", "GroupPolicyList": [OWNER_POLICY]},
        ],
        "Policies": [
            {
                "Arn": LOCAL_POLICY,
                "PolicyVersionList": [{"IsDefaultVersion": True, "Document": DOC}],
            }
        ],
    }
    snapshot = save_full_snapshot(
        directory,
        project,
        [
            entry(AUTH, "global", auth),
            entry(MANAGED, "global", [{"Arn": AWS_POLICY, "Document": DOC}]),
        ],
    )
    server = build_server(project.slug, base=base)

    def call(tool, **args):
        return read_call(server, tool, **args)

    assert "Phase started." in call("phase_start", phase_id="phase-5")
    tokens = {key: f"[[evidence:{snapshot}/{key}@global]]" for key in (AUTH, MANAGED)}
    return call, tokens


def _item_fact(pages, label):
    return json.loads(
        "".join(
            part
            for body, _ in pages
            for part in re.split(rf"\nFact {label} \(part \d+\):\n", body)[1:]
        )
    )


def _assignee(kind, identity, route, **fields):
    return {"identity_kind": kind, "identity": identity, "route": route, **fields}


@pytest.mark.parametrize("language", ["en", "es"])
def test_broad_policy_assignees_match_saved_assignments(tmp_path, language):
    call, tokens = _open(tmp_path, language)
    pages = list(_pages(call, "phase_facts", item_id="5.3"))
    assert TOTALS in pages[0][0]
    assert all(set(footer) == set(tokens.values()) for _, footer in pages)
    broad = _item_fact(pages, "broad_permissions")
    assert broad["coverage"] == "complete" and broad["coverage_gaps"] == []
    assert broad["evidence_keys"] == sorted(tokens)
    policies = {(row["policy"], row.get("owner", "")): row for row in broad["policies"]}

    by_policy = defaultdict(list)
    assignment_pages = _pages(call, "phase_facts", item_id="5.2")
    for row in _item_fact(assignment_pages, "policy_assignments")["assignments"]:
        owner = ""
        if row["policy_kind"] == "inline":
            owner = (
                f"group/{row['via_group']}"
                if row["route"] == "group"
                else f"{row['identity_kind']}/{row['identity']}"
            )
        by_policy[row["policy"], owner].append(
            {
                key: row[key]
                for key in ("identity_kind", "identity", "route", "via_group")
                if key in row
            }
        )
    for key, policy in policies.items():
        assert [row for row in policy["assignees"] if row["identity_kind"] != "group"] == by_policy[
            key
        ]

    assert policies[AWS_POLICY, ""]["assignees"] == [
        _assignee("user", "casey", "direct"),
        _assignee("user", "casey", "group", via_group="editors"),
        _assignee("role", "reporter", "role"),
    ]
    assert policies["Reports", "user/casey"]["assignees"] == [_assignee("user", "casey", "direct")]
    assert policies["Reports", "role/reporter"]["assignees"] == [
        _assignee("role", "reporter", "role")
    ]
    assert policies["Reports", "group/editors"]["assignees"] == [
        _assignee("group", "editors", "direct"),
        _assignee("user", "casey", "group", via_group="editors"),
    ]
    assert policies["Reports", "group/empty"]["assignees"] == [
        _assignee("group", "empty", "direct")
    ]
    assert policies[LOCAL_POLICY, ""]["assignees"] == []
    for key, policy in policies.items():
        assert policy.get("assignee_note") == (
            UNASSIGNED[language]
            if key in {(LOCAL_POLICY, ""), ("Reports", "group/empty")}
            else None
        )

    named = list(_pages(call, "read_evidence", fact=FACT))
    detail = json.loads("".join(body for body, _ in named))
    detail.pop("name_disclosure", None)
    detail_policies = {(row["policy"], row.get("owner", "")): row for row in detail["policies"]}
    aws = detail_policies[AWS_POLICY, ""]
    assert {k: v for k, v in broad.items() if k != "aws_managed_summary_note"} == {
        **detail,
        "policies": [
            {
                **{k: v for k, v in aws.items() if k not in ("allows", "denies")},
                "allow_statement_count": 1,
                "deny_statement_count": 0,
                "broad_signal_count": 1,
                "other_wildcard_count": 1,
                "full_control_wildcards": [],
                "exclusion_statements": [],
                "statement_gaps": [],
            }
            if row is aws
            else row
            for row in detail["policies"]
        ],
    }
    assert all(set(footer) == set(tokens.values()) for _, footer in named)

    for filters, key, matching, sources in (
        ({"policy": AWS_POLICY}, (AWS_POLICY, ""), None, {MANAGED}),
        ({"policy": LOCAL_POLICY}, (LOCAL_POLICY, ""), None, {AUTH}),
        (
            {"identity": "casey", "policy": AWS_POLICY},
            (AWS_POLICY, ""),
            ["user/casey"],
            {AUTH, MANAGED},
        ),
        ({"identity": "group/editors"}, ("Reports", "group/editors"), ["group/editors"], {AUTH}),
    ):
        selected = list(_pages(call, "phase_facts", item_id="5.3", **filters))
        detail = "".join(body.split("\n", 1)[1] for body, _ in selected)
        context, start, row = detail.partition('{"policy": ')
        assert "Coverage (unfiltered): complete" in context
        expected = detail_policies[key] if "policy" in filters else policies[key]
        assert json.loads(start + row) == (
            expected if matching is None else {**expected, "matching_identities": matching}
        )
        assert {token for _, footer in selected for token in footer} == {
            tokens[key] for key in sources
        }
