"""Exercise the AWS managed summary and its drill-down through in-memory MCP."""

import json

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
    _gaad,
)
from tests.mcp.test_broad_permissions_size import _axis, _item_fact
from tests.mcp.test_data_access_acceptance import _pages
from tests.mcp.test_reading import (
    call_server_tool,
    clean_read,
    entry,
    make_project,
    save_full_snapshot,
)

POLICIES = [AWS_POLICY, *(f"arn:aws-us-gov:iam::aws:policy/Example{i}" for i in range(3))]
MISSING = "arn:aws:iam::aws:policy/MissingDocument"
ASSIGNEES = [{"identity_kind": "role", "identity": "reporter", "route": "role"}]
TOTALS = "Totals: identities=1 | policies=7 | signals=202 | row gaps=9 | coverage gaps=1"
NOTES = {
    "en": "AWS managed policies are summarized. Filter by policy to see its full statements.",
    "es": (
        "Las políticas administradas por AWS se resumen. "
        "Filtra por política para ver sus declaraciones completas."
    ),
}
PARTIAL_ACTIONS = ["s3:Get*", "s3:List?ucket", "s3:Get*", "s3:GetObject"]
PARTIAL_RESOURCE = f"{REPORT}-*"
FULL_ACTIONS = ["*", "S3:*", "s3:Get*"]
FULL_CONDITION = {"Bool": {"aws:SecureTransport": "true"}}
EXCLUDED_ACTIONS = ["iam:*", "s3:DeleteObject"]
EXCLUDED_RESOURCES = [REPORT, PARTIAL_RESOURCE]
RESTRICTED_ACTIONS = ["s3:GetObject", "s3:List*"]
DOCUMENT = {
    "Statement": [
        _allow(
            PARTIAL_ACTIONS,
            ["arn:aws:s3", PARTIAL_RESOURCE],
            Sid="IncompleteResource",
            Condition={"FutureOperator": {"aws:PrincipalTag/team": "reporting"}},
        ),
        *(_allow(PARTIAL_ACTIONS, [REPORT, PARTIAL_RESOURCE]) for _ in range(47)),
        _allow(FULL_ACTIONS, ["*", PARTIAL_RESOURCE], Sid="Full", Condition=FULL_CONDITION),
        {"Effect": "Allow", "Action": RESTRICTED_ACTIONS, "NotResource": EXCLUDED_RESOURCES},
        {"Effect": "Deny", "NotAction": EXCLUDED_ACTIONS, "Resource": "*"},
        {"Effect": "Deny", "Action": "logs:*", "Resource": REPORT},
    ]
}
SMALL_DOCUMENT = {"Statement": _allow(["s3:Get*", "s3:GetObject"], REPORT)}


def _open(base, language):
    project = make_project(language=language)
    directory = create_project(project, base=base)
    snapshot = save_full_snapshot(
        directory,
        project,
        [
            entry(
                AUTH,
                "global",
                _gaad(
                    [("Reports", SMALL_DOCUMENT)],
                    policies=[
                        {
                            "Arn": LOCAL_POLICY,
                            "PolicyVersionList": [
                                {"IsDefaultVersion": True, "Document": SMALL_DOCUMENT}
                            ],
                        }
                    ],
                    attachments=[*POLICIES, MISSING, LOCAL_POLICY],
                ),
            ),
            entry(
                MANAGED,
                "global",
                [{"Arn": arn, "Document": DOCUMENT} for arn in POLICIES] + [{}],
            ),
        ],
    )
    server = build_server(project.slug, base=base)

    def call(tool, **args):
        if tool in ("phase_facts", "read_evidence"):  # these tests compare the names carried
            args.setdefault("detail", True)
        return clean_read(call_server_tool(server, tool, **args))

    assert "Phase started." in call("phase_start", phase_id="phase-5")
    return call, {key: f"[[evidence:{snapshot}/{key}@global]]" for key in (AUTH, MANAGED)}


def _selected(call, **filters):
    pages = list(_pages(call, "phase_facts", item_id="5.3", **filters))
    detail = "".join(body.split("\n", 1)[1] for body, _ in pages)
    context, start, rows = detail.partition('{"policy": ')
    decoder = json.JSONDecoder()
    selected = {}
    rows = start + rows
    while rows:
        row, end = decoder.raw_decode(rows)
        selected[row["policy"]] = row
        rows = rows[end:].lstrip()
    return context, selected, {token for _, footer in pages for token in footer}


@pytest.mark.parametrize("language", ["en", "es"])
def test_aws_managed_summary_fits_in_a_few_pages(tmp_path, language):
    call, _ = _open(tmp_path, language)
    pages = list(_pages(call, "phase_facts", item_id="5.3"))
    print(f"{language}: 5.3 = {len(pages)} pages")
    assert len(pages) <= 6


@pytest.mark.parametrize("language", ["en", "es"])
def test_aws_managed_summary_preserves_critical_detail_and_drills_down(tmp_path, language):
    call, tokens = _open(tmp_path, language)
    pages = list(_pages(call, "phase_facts", item_id="5.3"))
    fact = _item_fact(pages)
    assert TOTALS in pages[0][0]
    assert all(set(footer) == set(tokens.values()) for _, footer in pages)
    assert fact["coverage"] == "partial"
    assert fact["coverage_gaps"] == [
        {"evidence_key": MANAGED, "reason": "Managed policy record 5 has no readable ARN."}
    ]
    assert fact["evidence_keys"] == sorted(tokens)
    assert fact["aws_managed_summary_note"] == NOTES[language]
    rows = {row["policy"]: row for row in fact["policies"]}
    expected = {
        "policy": AWS_POLICY,
        "kind": "AWS managed",
        "evidence_key": MANAGED,
        "document_status": "readable",
        "scope_observation": "wildcard",
        "assignees": ASSIGNEES,
        "allow_statement_count": 50,
        "deny_statement_count": 2,
        "broad_signal_count": 50,
        "other_wildcard_count": 195,
        "full_control_wildcards": [
            {
                "statement": 49,
                "effect": "Allow",
                "sid": "Full",
                "condition": FULL_CONDITION,
                "action_wildcards": ["*", "S3:*"],
                "resource_wildcards": ["*"],
            },
            {"statement": 51, "effect": "Deny", "resource_wildcards": ["*"]},
            {"statement": 52, "effect": "Deny", "action_wildcards": ["logs:*"]},
        ],
        "exclusion_statements": [
            {
                "statement": 50,
                "effect": "Allow",
                "action_scope": _axis("Action", RESTRICTED_ACTIONS, ["s3:List*"]),
                "resource_scope": _axis("NotResource", EXCLUDED_RESOURCES, []),
            },
            {
                "statement": 51,
                "effect": "Deny",
                "action_scope": _axis("NotAction", EXCLUDED_ACTIONS, []),
                "resource_scope": _axis("Resource", ["*"], ["*"]),
            },
        ],
        "statement_gaps": [
            {
                "statement": 1,
                "effect": "Allow",
                "sid": "IncompleteResource",
                "scope_gap": "Incomplete resource ARNs are not expanded.",
                "condition_gap": "unsupported condition operator: FutureOperator",
            }
        ],
    }
    for arn in POLICIES:
        assert rows[arn] == {**expected, "policy": arn}
    assert rows[MISSING] == {
        **expected,
        "policy": MISSING,
        "attachment_evidence_key": AUTH,
        "document_status": "unavailable",
        "scope_observation": "unknown",
        "reason": "Policy document not found in saved inventory.",
        "allow_statement_count": 0,
        "deny_statement_count": 0,
        "broad_signal_count": 0,
        "other_wildcard_count": 0,
        "full_control_wildcards": [],
        "exclusion_statements": [],
        "statement_gaps": [],
    }

    named = list(_pages(call, "read_evidence", fact=FACT))
    assert all(set(footer) == set(tokens.values()) for _, footer in named)
    named_fact = json.loads("".join(body for body, _ in named))
    assert "aws_managed_summary_note" not in named_fact
    for key in ("coverage", "coverage_gaps", "evidence_keys"):
        assert named_fact[key] == fact[key]
    named_rows = {row["policy"]: row for row in named_fact["policies"]}
    for name in (LOCAL_POLICY, "Reports"):
        assert rows[name] == named_rows[name]
        assert rows[name]["allows"][0]["action_scope"] == {
            "field": "Action",
            "wildcards": ["s3:Get*"],
            "explicit_action_count": 1,
        }

    context, selected, sources = _selected(call, identity="role/reporter")
    assert NOTES[language] in context
    assert selected == {
        name: {**row, "matching_identities": ["role/reporter"]} for name, row in rows.items()
    }
    assert sources == set(tokens.values())

    for filters in ({"policy": AWS_POLICY}, {"policy": AWS_POLICY, "identity": "reporter"}):
        context, selected, sources = _selected(call, **filters)
        assert NOTES[language] not in context
        detail = named_rows[AWS_POLICY]
        # The named reader can mask the known synthetic path at a page boundary.
        for statement in detail["allows"]:
            values = statement["resource_scope"]["values"]
            if values[0] == "arn:aws:s3:::synthetic-reports<PATH_1>":
                values[0] = REPORT
        assert len(detail["allows"]) == 50 and len(detail["denies"]) == 2
        assert detail["allows"][0]["action_scope"] == {
            "field": "Action",
            "wildcards": PARTIAL_ACTIONS[:3],
            "explicit_action_count": 1,
        }
        if "identity" in filters:
            detail = {**detail, "matching_identities": ["role/reporter"]}
            assert sources == set(tokens.values())
        else:
            assert sources == {tokens[MANAGED]}
        assert selected == {AWS_POLICY: detail}
