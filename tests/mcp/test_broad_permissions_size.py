"""Bound the cost of reading broad permissions through the in-memory MCP client."""

import json
import re

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_broad_permissions_fact import (
    AUTH,
    AWS_POLICY,
    FACT,
    MANAGED,
    REPORT,
    _allow,
    _gaad,
)
from tests.mcp.test_data_access_acceptance import _pages
from tests.mcp.test_reading import call_server_tool, entry, make_project, save_full_snapshot

EXPLICIT = [f"example:GetMetadata{index:04}" for index in range(3000)]
WILDCARDS = ["S3:Get*", "s3:List?ucket", "S3:Get*"]
VARIABLE = "arn:aws:s3:::synthetic-reports/${aws:username}/*.csv"
# The existing model gate masks the path-like suffix after the variable.
SHOWN_VARIABLE = "arn:aws:s3:::synthetic-reports/${aws:username}<PATH_1>"
CONDITION = {"FutureOperator": {"aws:PrincipalTag/team": "reporting"}}
EXCLUDED_ACTIONS = ["s3:PutObject", "logs:Describe*", "s3:DeleteObject"]
EXCLUDED_RESOURCES = [REPORT, "arn:aws:s3:::public-reports/*"]
DENIED = "example:DeleteMetadata"
NOTES = {
    "en": (
        "Explicit actions are counted, not listed. "
        "Full statements are in the policy's saved evidence."
    ),
    "es": (
        "Las acciones explícitas se cuentan, no se enumeran. "
        "Las declaraciones completas están en la evidencia guardada de la política."
    ),
}
STATEMENTS = [
    _allow(
        [WILDCARDS[0], *EXPLICIT[:1500], *WILDCARDS[1:]],
        [VARIABLE, REPORT],
        Sid="ReadReports",
        Condition=CONDITION,
    ),
    _allow(EXPLICIT[1500:], "*", Sid="ReadMetadata"),
    {"Effect": "Allow", "NotAction": EXCLUDED_ACTIONS, "NotResource": EXCLUDED_RESOURCES},
    {"Effect": "Deny", "Action": [DENIED, "s3:Delete*", DENIED], "Resource": "*"},
]
TOTALS = "Totals: identities=1 | policies=1 | signals=3 | row gaps=2 | coverage gaps=0"


def _open(base, language, statements):
    project = make_project(language=language)
    directory = create_project(project, base=base)
    snapshot = save_full_snapshot(
        directory,
        project,
        [
            entry(AUTH, "global", _gaad(attachments=[AWS_POLICY])),
            entry(MANAGED, "global", [{"Arn": AWS_POLICY, "Document": {"Statement": statements}}]),
        ],
    )
    server = build_server(project.slug, base=base)

    def call(tool, **args):
        return call_server_tool(server, tool, **args)

    assert "Phase started." in call("phase_start", phase_id="phase-5")
    tokens = {key: f"[[evidence:{snapshot}/{key}@global]]" for key in (AUTH, MANAGED)}
    return call, tokens


def _named_fact(named):
    fact = json.loads("".join(body for body, _ in named))
    fact.pop("name_disclosure", None)  # Only the detail-mode notice, not part of the fact.
    return fact


def _item_fact(pages):
    return json.loads(
        "".join(
            part
            for body, _ in pages
            for part in re.split(r"\nFact broad_permissions \(part \d+\):\n", body)[1:]
        )
    )


def _axis(field, values, wildcards):
    return {"field": field, "values": values, "wildcards": wildcards}


def _actions(wildcards, count):
    return {"field": "Action", "wildcards": wildcards, "explicit_action_count": count}


@pytest.mark.parametrize("language", ["en", "es"])
def test_large_managed_policy_fits_in_a_few_pages(tmp_path, language):
    call, tokens = _open(tmp_path, language, STATEMENTS)
    first = call("phase_facts", item_id="5.3")
    assert TOTALS in first
    total = int(re.match(r"Page 1 of (\d+)\n", first)[1])
    print(f"{language}: 5.3 = {total} pages")
    assert total <= 4

    pages = list(_pages(call, "phase_facts", item_id="5.3", detail=True))
    named = list(_pages(call, "read_evidence", fact=FACT, detail=True))
    fact = _item_fact(pages)
    detail = _named_fact(named)
    assert all(set(footer) == set(tokens.values()) for _, footer in [*pages, *named])
    assert detail["action_compaction_note"] == NOTES[language]
    assert "action_compaction_note" not in fact
    assert fact["coverage"] == "partial" and fact["coverage_gaps"] == []
    assert set(fact["evidence_keys"]) == set(tokens)
    (policy,) = detail["policies"]
    assert policy == {
        "policy": AWS_POLICY,
        "kind": "AWS managed",
        "evidence_key": MANAGED,
        "document_status": "readable",
        "scope_observation": "wildcard",
        "assignees": [{"identity_kind": "role", "identity": "reporter", "route": "role"}],
        "allows": [
            {
                "statement": 1,
                "sid": "ReadReports",
                "action_scope": _actions(WILDCARDS, 1500),
                "resource_scope": _axis("Resource", [SHOWN_VARIABLE, REPORT], [SHOWN_VARIABLE]),
                "scope_gap": "Policy variable expressions in resource scope are not resolved.",
                "condition": CONDITION,
                "condition_gap": "unsupported condition operator: FutureOperator",
            },
            {
                "statement": 2,
                "sid": "ReadMetadata",
                "action_scope": _actions([], 1500),
                "resource_scope": _axis("Resource", ["*"], ["*"]),
            },
            {
                "statement": 3,
                "action_scope": _axis("NotAction", EXCLUDED_ACTIONS, []),
                "resource_scope": _axis("NotResource", EXCLUDED_RESOURCES, []),
            },
        ],
        "denies": [
            {
                "statement": 4,
                "action_scope": _actions(["s3:Delete*"], 2),
                "resource_scope": _axis("Resource", ["*"], ["*"]),
            },
        ],
    }

    summary = {
        **{k: v for k, v in policy.items() if k not in ("allows", "denies")},
        "allow_statement_count": 3,
        "deny_statement_count": 1,
        "broad_signal_count": 3,
        "other_wildcard_count": 5,
        "full_control_wildcards": [
            {"statement": 2, "effect": "Allow", "sid": "ReadMetadata", "resource_wildcards": ["*"]},
            {"statement": 4, "effect": "Deny", "resource_wildcards": ["*"]},
        ],
        "exclusion_statements": [{**policy["allows"][2], "effect": "Allow"}],
        "statement_gaps": [
            {
                "statement": 1,
                "effect": "Allow",
                "sid": "ReadReports",
                "scope_gap": "Policy variable expressions in resource scope are not resolved.",
                "condition_gap": "unsupported condition operator: FutureOperator",
            }
        ],
    }
    assert {k: v for k, v in fact.items() if k != "aws_managed_summary_note"} == {
        **{k: v for k, v in detail.items() if k != "action_compaction_note"},
        "policies": [summary],
    }
    for filters in ({"identity": "role/reporter"}, {"policy": AWS_POLICY}):
        filtered = list(_pages(call, "phase_facts", item_id="5.3", detail=True, **filters))
        identity = "identity" in filters
        sources = set(tokens.values()) if identity else {tokens[MANAGED]}
        selected = "".join(body.split("\n", 1)[1] for body, _ in filtered)
        context, _, row = selected.partition('{"policy": ')
        assert (NOTES[language] in context) == (not identity)
        assert json.loads('{"policy": ' + row) == (
            {**summary, "matching_identities": ["role/reporter"]} if identity else policy
        )
        assert {token for _, footer in filtered for token in footer} == sources
        pages.extend(filtered)
    output = "".join(body for body, _ in [*pages, *named])
    assert "example:GetMetadata" not in output and DENIED not in output


@pytest.mark.parametrize("language", ["en", "es"])
def test_no_note_without_counted_actions(tmp_path, language):
    call, _ = _open(tmp_path, language, [STATEMENTS[2], _allow(WILDCARDS, REPORT)])
    pages = list(_pages(call, "phase_facts", item_id="5.3", detail=True))
    named = list(_pages(call, "read_evidence", fact=FACT, detail=True))
    filtered = list(_pages(call, "phase_facts", item_id="5.3", detail=True, policy=AWS_POLICY))
    fact = _item_fact(pages)
    assert "action_compaction_note" not in fact
    detail = _named_fact(named)
    (policy,) = detail["policies"]
    assert policy["allows"][1]["action_scope"] == _actions(WILDCARDS, 0)
    assert {k: v for k, v in fact.items() if k != "aws_managed_summary_note"} == {
        **detail,
        "policies": [
            {
                **{k: v for k, v in policy.items() if k not in ("allows", "denies")},
                "allow_statement_count": 2,
                "deny_statement_count": 0,
                "broad_signal_count": 2,
                "other_wildcard_count": 3,
                "full_control_wildcards": [],
                "exclusion_statements": [{**policy["allows"][0], "effect": "Allow"}],
                "statement_gaps": [],
            }
        ],
    }
    assert all(NOTES[language] not in body for body, _ in [*pages, *named, *filtered])


def test_named_fact_keeps_exclusions_across_many_pages(tmp_path):
    resources = [f"{REPORT}-{index:04}/*" for index in range(350)]
    statements = [
        {"Effect": "Allow", "Action": EXPLICIT, "NotResource": resources},
        {"Effect": "Deny", "NotAction": EXCLUDED_ACTIONS, "Resource": "*"},
    ]
    call, tokens = _open(tmp_path, "en", statements)
    named = list(_pages(call, "read_evidence", fact=FACT, detail=True))
    assert len(named) > 4
    assert all(set(footer) == set(tokens.values()) for _, footer in named)
    fact = _named_fact(named)
    item = _item_fact(_pages(call, "phase_facts", item_id="5.3", detail=True))
    (policy,) = fact["policies"]
    assert {k: v for k, v in item.items() if k != "aws_managed_summary_note"} == {
        **{k: v for k, v in fact.items() if k != "action_compaction_note"},
        "policies": [
            {
                **{k: v for k, v in policy.items() if k not in ("allows", "denies")},
                "allow_statement_count": 1,
                "deny_statement_count": 1,
                "broad_signal_count": 1,
                "other_wildcard_count": 0,
                "full_control_wildcards": [
                    {"statement": 2, "effect": "Deny", "resource_wildcards": ["*"]}
                ],
                "exclusion_statements": [
                    {
                        **policy["allows"][0],
                        "effect": "Allow",
                        "action_scope": _axis("Action", EXPLICIT, []),
                    },
                    {**policy["denies"][0], "effect": "Deny"},
                ],
                "statement_gaps": [],
            }
        ],
    }
    assert policy["allows"][0]["resource_scope"] == _axis("NotResource", resources, [])
    assert policy["denies"][0]["action_scope"] == _axis("NotAction", EXCLUDED_ACTIONS, [])
