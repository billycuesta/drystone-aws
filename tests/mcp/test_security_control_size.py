"""Read compact 5.9 facts from synthetic saved policies through phase_facts."""

import json
import re

import pytest

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_data_access_acceptance import (
    PARAMETER_VALUE,
    REGION,
    SECRET_VALUE,
    SECRETS,
    SSM,
    _allow,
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
from tests.mcp.test_security_control_permissions import (
    CONDITION,
    DETECTION,
    LOGGING,
    NETWORK,
    POINT,
)

POLICY = "arn:aws:iam::aws:policy/ExampleControlReview"
GROUP = "reviewers"
RESOURCE = "arn:aws:logs:us-east-1:123456789012:log-group:example:*"
FIRST = ["LOGS:Put*", "ec2:ModifySecurityGroupRules"]
SECOND = ["config:PutConfigurationRecorder", "cloudwatch:PutMetricAlarm"]
UNRELATED = [f"example:GetMetadata{index:04}" for index in range(1500)]
STATEMENTS = [
    _allow(
        [*UNRELATED[:750], *FIRST, *UNRELATED[750:]],
        RESOURCE,
        Sid="ReviewLogging",
        Condition=CONDITION,
    ),
    _allow([*SECOND, *UNRELATED], Sid="ReviewDetection"),
]
SIGNALS = {LOGGING: [1], NETWORK: [1], DETECTION: [2]}
NOTES = {
    "en": "Full statements are in the policy's saved evidence.",
    "es": "Las declaraciones completas están en la evidencia guardada de la política.",
}


def _open(base, language, auth, managed):
    project = make_project(language=language, regions=[REGION])
    directory = create_project(project, base=base)
    save_full_snapshot(
        directory,
        project,
        [
            entry(AUTH, "global", auth),
            entry(MANAGED, "global", managed),
            entry(SECRETS, REGION, [{"Name": "test-secret", "SecretString": SECRET_VALUE}]),
            entry(SSM, REGION, [{"Name": "test-param", "Value": PARAMETER_VALUE}]),
        ],
    )
    server = build_server(project.slug, base=base)

    def call(tool, **args):
        text = call_server_tool(server, tool, **args)
        assert SECRET_VALUE not in text and PARAMETER_VALUE not in text
        return text

    assert "Phase started." in call("phase_start", phase_id="phase-5")
    return call


def _large_review(base, language, count, statements=STATEMENTS):
    users = [
        identity_user("direct-reviewer", AttachedManagedPolicies=[attachment(POLICY)]),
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
    return int(re.match(r"Page 1 of (\d+)\n", call("phase_facts", item_id=POINT))[1])


def _fact(call, detail=None, **filters):
    detail = bool(filters) if detail is None else detail
    pages = list(_pages(call, "phase_facts", item_id=POINT, detail=detail, **filters))
    assert all(body.startswith("Item 5.9 | Evidence status and facts\n") for body, _ in pages)
    return _join_fact(
        part
        for body, _ in pages
        for part in re.split(r"\nFact security_control_permissions \(part \d+\):\n", body)[1:]
    ), pages[0][0]


@pytest.mark.parametrize("language", ["en", "es"])
def test_large_shared_policy_fits_in_a_few_pages(tmp_path, language):
    smaller = _large_review(tmp_path / "five", language, 5)
    larger = _large_review(tmp_path / "nine", language, 9)
    five, nine = _page_count(smaller), _page_count(larger)
    print(f"{language}: five assignees = {five} pages; nine assignees = {nine} pages")
    assert max(five, nine) <= 8
    assert 0 <= nine - five <= 2
    for count, call in ((5, smaller), (9, larger)):
        fact, summary = _fact(call, detail=True)
        payload = json.dumps(fact)
        assert all(pattern not in payload for pattern in UNRELATED)
        routes = count + 1
        assert len(fact["assignments"]) == routes
        assert all(row["signals"] == SIGNALS for row in fact["assignments"])
        assert (
            f"Totals: identities={count} | policies=1 | signals={3 * routes} | "
            "row gaps=0 | coverage gaps=0"
        ) in summary
        assert f"Families: {DETECTION}={routes}, {LOGGING}={routes}, {NETWORK}={routes}" in summary
        assert "matching_statements | pages=" in summary
        assert NOTES[language] in summary
        assert fact["matching_statements"] == [
            {
                "policy": POLICY,
                "evidence_key": MANAGED,
                "statements": [
                    {
                        "statement": number,
                        "sid": raw["Sid"],
                        "families": families,
                        "matched_actions": patterns,
                        "omitted_actions": 1500,
                        "resource_scope": {"field": "Resource", "values": [raw["Resource"]]},
                        **({"condition": CONDITION} if number == 1 else {}),
                        "assignees": [
                            {"identity_kind": "user", "identity": name, "route": route, **extra}
                            for name, route, extra in (
                                ("direct-reviewer", "direct", {}),
                                ("both-routes", "direct", {}),
                                ("both-routes", "group", {"via_group": GROUP}),
                                *(
                                    (f"member-{i}", "group", {"via_group": GROUP})
                                    for i in range(count - 2)
                                ),
                            )
                        ],
                    }
                    for number, (raw, families, patterns) in enumerate(
                        zip(
                            STATEMENTS,
                            ([LOGGING, NETWORK], [DETECTION]),
                            (FIRST, SECOND),
                            strict=True,
                        ),
                        1,
                    )
                ],
            }
        ]


def test_shared_statement_appears_exactly_once(tmp_path):
    # Short policies let this reach the count assertions even on the verbose baseline.
    statements = [
        {**raw, "Action": patterns}
        for raw, patterns in zip(STATEMENTS, (FIRST, SECOND), strict=True)
    ]
    fact, _ = _fact(_large_review(tmp_path, "en", 5, statements))
    payload = json.dumps(fact)
    assert (payload.count('"sid": "ReviewLogging"'), payload.count('"sid": "ReviewDetection"')) == (
        1,
        1,
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_filters_include_only_the_referenced_statements_and_routes(tmp_path, language):
    call = _large_review(tmp_path, language, 5)
    fact, _ = _fact(call, detail=True)
    (policy,) = fact["matching_statements"]
    logging, detection = policy["statements"]
    assert (logging["statement"], detection["statement"]) == (1, 2)
    for filters, assignments, statements in (
        ({"policy": POLICY}, fact["assignments"], policy["statements"]),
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
            {"family": LOGGING},
            [
                {
                    **{k: v for k, v in row.items() if k != "statement_gaps"},
                    "signals": {LOGGING: [1]},
                }
                for row in fact["assignments"]
            ],
            [{**logging, "families": [LOGGING]}],
        ),
    ):
        filtered, _ = _fact(call, **filters)
        assert filtered == {
            "assignments": assignments,
            "matching_statements": [{**policy, "statements": statements}],
            "evidence_keys": sorted((AUTH, MANAGED)),
            "statement_index_note": fact["statement_index_note"],
        }
        assert NOTES[language] in filtered["statement_index_note"]


def test_policy_index_distinguishes_owners_and_keeps_coverage_gaps(tmp_path):
    name = POLICY.rsplit("/", 1)[-1]
    local = f"arn:aws:iam::123456789012:policy/{name}"
    missing = "arn:aws:iam::aws:policy/NotSaved"
    not_action = {"Effect": "Allow", "NotAction": ["s3:*"], "Resource": ["*"]}
    auth = authorization(
        identity_user(
            "one",
            AttachedManagedPolicies=[attachment(POLICY), attachment(local)],
            UserPolicyList=[inline(name, _allow(FIRST[0]), not_action)],
        ),
        identity_user(
            "two",
            AttachedManagedPolicies=[attachment(missing)],
            UserPolicyList=[inline(name, _allow(SECOND[0]))],
        ),
        policies=[
            {
                "Arn": local,
                "PolicyVersionList": [
                    {"IsDefaultVersion": True, "Document": {"Statement": [_allow(FIRST[1])]}}
                ],
            }
        ],
    )
    call = _open(tmp_path, "en", auth, [{"Arn": POLICY, "Document": {"Statement": [_allow("*")]}}])
    fact, summary = _fact(call, detail=True)
    assert "Totals: identities=2 | policies=5 | signals=6 | row gaps=2 | coverage gaps=0" in summary
    assert fact["coverage"] == "partial"
    assert [
        (
            p["policy"],
            p.get("owner"),
            p["evidence_key"],
            [s["matched_actions"] for s in p["statements"]],
        )
        for p in fact["matching_statements"]
    ] == [
        (POLICY, None, MANAGED, [["*"]]),
        (local, None, AUTH, [[FIRST[1]]]),
        (name, "user/one", AUTH, [[FIRST[0]]]),
        (name, "user/two", AUTH, [[SECOND[0]]]),
    ]
    same_name, _ = _fact(call, policy=name)
    assert same_name["matching_statements"] == fact["matching_statements"][2:]
    assert same_name["assignments"] == [row for row in fact["assignments"] if row["policy"] == name]
    two, _ = _fact(call, identity="user/two")
    assert two["matching_statements"] == fact["matching_statements"][3:]
    assert two["assignments"] == [row for row in fact["assignments"] if row["identity"] == "two"]
    assert same_name["assignments"][0]["statement_gaps"] == [
        {"statement": 2, "reason": "Unsupported Allow with NotAction; exclusions are not expanded."}
    ]
    unavailable, _ = _fact(call, policy=missing)
    (row,) = unavailable["assignments"]
    assert row["document"]["status"] == "unavailable" and row["signals"] == {}
    assert unavailable["matching_statements"] == []
