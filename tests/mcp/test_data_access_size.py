"""Bound the cost of reading a large shared policy through phase_facts."""

import json
import re

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_data_access_acceptance import (
    CONDITION,
    DECRYPTION,
    FAMILIES,
    ITEM,
    REGION,
    SECRET_READS,
    STORES,
    _allow,
    _assert_bounded_claims,
    _capture,
    _item_fact,
    _join_fact,
    _pages,
)
from tests.mcp.test_privilege_change import attachment, authorization, inline
from tests.mcp.test_reading import (
    AUTH,
    MANAGED,
    call_server_tool,
    entry,
    identity_user,
    make_project,
    save_full_snapshot,
)

POLICY = "arn:aws:iam::aws:policy/ReadOnlyAccess"
GROUP = "reviewers"
RESOURCE = "arn:aws:s3:::example-reports/*"
FIRST = ["S3:Get*", "kms:Decrypt", "ssm:GetParameter", "dynamodb:Scan"]
SECOND = ["secretsmanager:GetSecretValue", "s3:GetObject", "rds-db:connect"]
UNRELATED = [f"example:GetMetadata{index:04}" for index in range(1500)]
STATEMENTS = [
    _allow(
        [*UNRELATED[:750], *FIRST, *UNRELATED[750:]],
        RESOURCE,
        Sid="ReadReports",
        Condition=CONDITION,
    ),
    _allow([*SECOND, *UNRELATED], Sid="ReadStoreMetadata"),
]
SIGNALS = {SECRET_READS: [1, 2], DECRYPTION: [1], STORES: [1, 2]}


def _open(base, language, auth, managed):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=base)
    save_full_snapshot(
        directory,
        project,
        [
            entry(AUTH, "global", auth),
            entry(MANAGED, "global", managed),
            *(row for row in _capture("complete") if row.key not in (AUTH, MANAGED)),
        ],
    )
    server = build_server(project.slug, base=base)

    def call(tool, **args):
        output = call_server_tool(server, tool, **args)
        _assert_bounded_claims(output)
        return output

    call("phase_start", phase_id="phase-5")
    return call


def _large_review(base, language, count, statements=STATEMENTS):
    users = [
        identity_user("direct-reader", AttachedManagedPolicies=[attachment(POLICY)]),
        identity_user(
            "both-routes", AttachedManagedPolicies=[attachment(POLICY)], GroupList=[GROUP]
        ),
        *(identity_user(f"member-{i}", GroupList=[GROUP]) for i in range(count - 2)),
    ]
    group = {"GroupName": GROUP, "AttachedManagedPolicies": [attachment(POLICY)]}
    return _open(
        base,
        language,
        authorization(*users, groups=[group]),
        [{"Arn": POLICY, "Document": {"Statement": statements}}],
    )


def _page_count(call):
    first = call("phase_facts", item_id=ITEM)
    return int(re.match(r"Page 1 of (\d+)\n", first)[1])


@pytest.mark.parametrize("language", ["en", "es"])
def test_large_shared_policy_fits_in_a_few_pages(tmp_path, language):
    smaller = _large_review(tmp_path / "five", language, 5)
    larger = _large_review(tmp_path / "nine", language, 9)
    five_pages, nine_pages = _page_count(smaller), _page_count(larger)
    print(f"{language}: five assignees = {five_pages} pages; nine assignees = {nine_pages} pages")
    assert max(five_pages, nine_pages) <= 12
    assert 0 <= nine_pages - five_pages <= 2
    for count, call in ((5, smaller), (9, larger)):
        fact, pages = _item_fact(call, detail=True)
        payload = json.dumps(fact)
        assert all(pattern not in payload for pattern in UNRELATED)
        assert len(fact["assignments"]) == count + 1
        assert all(row["signals"] == SIGNALS for row in fact["assignments"])
        assert (
            f"Totals: identities={count} | policies=1 | signals={5 * (count + 1)} | "
            "row gaps=0 | coverage gaps=0"
        ) in pages[0][0]
        assert (
            f"Families: data store reads={2 * (count + 1)}, decryption={count + 1}, "
            f"secret reads={2 * (count + 1)}"
        ) in pages[0][0]
        (policy,) = fact["matching_statements"]
        assert policy["policy"] == POLICY and policy["evidence_key"] == MANAGED
        assignees = [
            {
                field: row[field]
                for field in ("identity_kind", "identity", "route", "via_group")
                if field in row
            }
            for row in fact["assignments"]
        ]
        assert [(row["identity"], row["route"], row.get("via_group")) for row in assignees] == [
            ("direct-reader", "direct", None),
            ("both-routes", "direct", None),
            ("both-routes", "group", GROUP),
            *((f"member-{i}", "group", GROUP) for i in range(count - 2)),
        ]
        assert policy["statements"] == [
            {
                "statement": number,
                "sid": raw["Sid"],
                "families": families,
                "matched_actions": patterns,
                "omitted_actions": 1500,
                "resource_scope": {"field": "Resource", "values": [raw["Resource"]]},
                **({"condition": CONDITION} if number == 1 else {}),
                "assignees": assignees,
            }
            for number, (raw, families, patterns) in enumerate(
                zip(
                    STATEMENTS,
                    (list(FAMILIES), [SECRET_READS, STORES]),
                    (FIRST, SECOND),
                    strict=True,
                ),
                1,
            )
        ]
        evidence_note = {
            "en": "Full statements are in the policy's saved evidence.",
            "es": "Las declaraciones completas están en la evidencia guardada de la política.",
        }
        assert evidence_note[language] in pages[0][0]


def test_shared_statement_appears_exactly_once(tmp_path):
    # Use short statements here so the assertion also runs on the verbose baseline.
    statements = [
        {**raw, "Action": patterns}
        for raw, patterns in zip(STATEMENTS, (FIRST, SECOND), strict=True)
    ]
    call = _large_review(tmp_path, "en", 5, statements)
    fact, _ = _item_fact(call)
    payload = json.dumps(fact)
    copies = (payload.count('"sid": "ReadReports"'), payload.count('"sid": "ReadStoreMetadata"'))
    assert copies == (1, 1)


def _filtered_fact(call, detail=None, **filters):
    detail = bool(filters) if detail is None else detail
    parts = [
        part
        for body, _ in _pages(call, "phase_facts", item_id=ITEM, detail=detail, **filters)
        for part in re.split(r"\nFact data_access_permissions \(part \d+\):\n", body)[1:]
    ]
    return _join_fact(parts)


@pytest.mark.parametrize("language", ["en", "es"])
def test_filters_include_only_the_referenced_statements_and_routes(tmp_path, language):
    call = _large_review(tmp_path, language, 5)
    fact = _filtered_fact(call, detail=True)
    (policy,) = fact["matching_statements"]
    decrypt, other = policy["statements"]
    assert decrypt["statement"] == 1 and other["statement"] == 2
    for filters, assignments, statements in (
        (
            {"policy": POLICY},
            fact["assignments"],
            policy["statements"],
        ),
        (
            {"identity": "user/both-routes"},
            [row for row in fact["assignments"] if row["identity"] == "both-routes"],
            [
                {
                    **stmt,
                    "assignees": [a for a in stmt["assignees"] if a["identity"] == "both-routes"],
                }
                for stmt in policy["statements"]
            ],
        ),
        (
            {"family": DECRYPTION},
            [
                {
                    **{k: v for k, v in row.items() if k != "statement_gaps"},
                    "signals": {DECRYPTION: [1]},
                }
                for row in fact["assignments"]
            ],
            [{**decrypt, "families": [DECRYPTION]}],
        ),
    ):
        assert _filtered_fact(call, **filters) == {
            "assignments": assignments,
            "matching_statements": [{**policy, "statements": statements}],
            "evidence_keys": sorted((AUTH, MANAGED)),
            "statement_index_note": fact["statement_index_note"],
        }


def test_policy_identity_keeps_inline_owners_and_managed_references_separate(tmp_path):
    local = "arn:aws:iam::123456789012:policy/ReadOnlyAccess"
    missing = "arn:aws:iam::aws:policy/NotSaved"
    name = "ReadOnlyAccess"
    not_action = {"Effect": "Allow", "NotAction": ["s3:*"], "Resource": ["*"]}
    auth = authorization(
        identity_user(
            "one",
            AttachedManagedPolicies=[attachment(POLICY), attachment(local)],
            UserPolicyList=[inline(name, _allow("kms:Decrypt"), not_action)],
        ),
        identity_user(
            "two",
            AttachedManagedPolicies=[attachment(missing)],
            UserPolicyList=[inline(name, _allow("s3:Get*"))],
        ),
        policies=[
            {
                "Arn": local,
                "PolicyVersionList": [
                    {
                        "IsDefaultVersion": True,
                        "Document": {"Statement": [_allow("ssm:GetParameter")]},
                    }
                ],
            }
        ],
    )
    call = _open(
        tmp_path,
        "en",
        auth,
        [{"Arn": POLICY, "Document": {"Statement": [_allow("*")]}}],
    )
    fact, pages = _item_fact(call, detail=True)
    assert (
        "Totals: identities=2 | policies=5 | signals=6 | row gaps=2 | coverage gaps=0"
        in pages[0][0]
    )
    assert fact["coverage"] == "partial"
    assert [
        (
            policy["policy"],
            policy.get("owner"),
            policy["evidence_key"],
            [s["matched_actions"] for s in policy["statements"]],
        )
        for policy in fact["matching_statements"]
    ] == [
        (POLICY, None, MANAGED, [["*"]]),
        (local, None, AUTH, [["ssm:GetParameter"]]),
        (name, "user/one", AUTH, [["kms:Decrypt"]]),
        (name, "user/two", AUTH, [["s3:Get*"]]),
    ]
    inline_rows = _filtered_fact(call, policy=name)
    assert inline_rows["matching_statements"] == fact["matching_statements"][2:]
    assert inline_rows["assignments"] == [
        row for row in fact["assignments"] if row["policy"] == name
    ]
    (gap,) = inline_rows["assignments"][0]["statement_gaps"]
    assert (gap["statement"], gap["declaration"]) == (2, not_action)
    unavailable = _filtered_fact(call, policy=missing)
    (row,) = unavailable["assignments"]
    assert row["document"]["status"] == "unavailable" and row["signals"] == {}
    assert unavailable["matching_statements"] == []
