"""Exercise compact permissions reads through the in-memory MCP client and saved evidence."""

import re

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_reading import (
    call_server_tool,
    evidence_footer,
    identity_role,
    save_full_snapshot,
    unalias,
    untrusted_payload,
    without_long_read_notice,
)
from tests.project.test_project_store import make_project

AUTH = "iam/authorization_details"
MANAGED = "iam/managed_policy_documents"
AWS_POLICY = "arn:aws:iam::aws:policy/ExampleReports"
FAKE_TOKEN = "[[evidence:pretend/iam/other@global]]"


def allow(action, resource="*"):
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def inline(name, statements):
    return {"PolicyName": name, "PolicyDocument": {"Statement": statements}}


@pytest.fixture
def saved(tmp_path):
    def setup(roles, managed=None):
        project = make_project(language="en")
        directory = create_project(project, base=tmp_path)
        entries = [
            entry(
                AUTH,
                "global",
                {
                    "UserDetailList": [],
                    "GroupDetailList": [],
                    "RoleDetailList": roles,
                    "Policies": [],
                },
            )
        ]
        if managed is not None:
            entries.append(managed)
        snapshot = save_full_snapshot(directory, project, entries)
        server = build_server(project.slug, base=tmp_path)

        def tool(item_id, **kwargs):
            output = unalias(
                call_server_tool(
                    server, "phase_facts", item_id=item_id, **{"detail": True, **kwargs}
                )
            )
            assert len(output) <= 4096
            payload, *footer = evidence_footer(without_long_read_notice(output))
            header, block = payload.split("\n", 1) if output.startswith("Page ") else ("", payload)
            body = untrusted_payload(block)
            assert FAKE_TOKEN not in output
            return header, body, set(footer)

        return tool, directory, {e.key: f"[[evidence:{snapshot}/{e.key}@global]]" for e in entries}

    return setup


def later_pages(body, prefix):
    row = next(line for line in body.splitlines() if line.startswith(prefix))
    match = re.search(r"\| pages=(\d+)(?:-(\d+))?", row)
    assert match, row
    return int(match[1]), int(match[2] or match[1])


def test_large_broad_fact_is_answerable_from_summary_and_index(saved):
    path = "annual/reports/" * 12
    large = [allow("s3:Get*", [f"arn:aws:s3:::synthetic-{n}/{path}*"]) for n in range(1700)]
    large[-1]["Sid"] = "EndMarker"
    tiny = inline("Tiny", [allow("s3:GetObject", "arn:aws:s3:::synthetic-read/one")])
    tool, directory, tokens = saved(
        [
            identity_role("noisy", RolePolicyList=[inline("ManyPaths", large)]),
            identity_role("reader", RolePolicyList=[tiny]),
            identity_role("quiet", RolePolicyList=[{"PolicyName": FAKE_TOKEN}]),
        ]
    )
    before = read_logbook(directory).entries

    header, summary, footer = tool("5.3")
    total = int(header.rsplit(" ", 1)[1])
    assert total > 300  # This many legacy detail pages, plus the compact summary.
    assert "Permissions summary" in summary
    assert "identities=3 | policies=3 | signals=1700 | row gaps=1 | coverage gaps=0" in summary
    assert "Coverage: partial" in summary
    assert "effective permissions are not evaluated" in summary
    assert 'Identity "role/noisy" | signals=1700 | gaps=0' in summary
    assert 'Identity "role/reader" | signals=0 | gaps=0' in summary
    assert 'Identity "role/quiet" | signals=0 | gaps=1' in summary
    assert 'Policy "ManyPaths" ("role/noisy") | signals=1700 | gaps=0' in summary
    assert "EndMarker" not in summary
    assert footer == {tokens[AUTH]}

    first, last = later_pages(summary, 'Policy "ManyPaths"')
    assert 1 < first < last <= total
    assert '"policy": "ManyPaths"' in tool("5.3", page=first)[1]
    assert '"sid": "EndMarker"' in tool("5.3", page=last)[1]
    first, last = later_pages(summary, 'Identity "role/reader"')
    assert first == last and '"policy": "Tiny"' in tool("5.3", page=first)[1]
    assert "Page out of range" in tool("5.3", page=total + 1)[1]

    for filters in (
        {"identity": "reader"},
        {"policy": "Tiny"},
        {"identity": "role/reader", "policy": "Tiny"},
    ):
        header, detail, footer = tool("5.3", **filters)
        assert header == "Page 1 of 1"
        assert '"policy": "Tiny"' in detail and "synthetic-read/one" in detail
        assert "ManyPaths" not in detail and "noisy" not in detail
        assert footer == {tokens[AUTH]}
    for filters in ({"identity": "not-saved"}, {"policy": "not-saved"}):
        _, message, footer = tool("5.3", **filters)
        assert f"Unknown {next(iter(filters))}" in message and not footer
    assert read_logbook(directory).entries == before


@pytest.mark.parametrize(
    ("item", "action", "count"),
    [
        ("5.1", "*", "grants"),
        ("5.2", "s3:GetObject", "assignments"),
        ("5.4", "iam:PutRolePolicy", "signals"),
        ("5.9", "cloudtrail:StopLogging", "signals"),
    ],
)
def test_other_permission_summaries_and_filters(saved, item, action, count):
    tool, _, tokens = saved(
        [
            identity_role("reviewer", RolePolicyList=[inline("First", [allow(action)])]),
            identity_role("incomplete", AttachedManagedPolicies=[{"PolicyArn": AWS_POLICY}]),
            identity_role("idle"),
        ],
        entry(MANAGED, "global", None, CollectionStatus.access_denied),
    )
    header, summary, footer = tool(item)
    assert header.startswith("Page 1 of ")
    assert "Permissions summary" in summary
    assert f'Identity "role/reviewer" | {count}=1 | gaps=' in summary
    assert f'Identity "role/incomplete" | {count}={int(item == "5.2")} | gaps=1' in summary
    assert f'Identity "role/idle" | {count}=0 | gaps=0' in summary
    assert "access_denied" in summary
    assert footer == set(tokens.values())
    assert "First" in tool(item, page=later_pages(summary, 'Identity "role/reviewer"')[0])[1]

    header, detail, footer = tool(
        item, identity="arn:aws:iam::123456789012:role/reviewer", policy="First"
    )
    assert header in {"Page 1 of 1", "Page 1 of 2"}
    assert "First" in detail and "reviewer" in detail
    assert "incomplete" not in detail and AWS_POLICY not in detail
    assert footer == {tokens[AUTH]}


def test_managed_policy_filters_cite_attachment_only_when_used(saved):
    tool, _, tokens = saved(
        [
            identity_role("operator", AttachedManagedPolicies=[{"PolicyArn": AWS_POLICY}]),
            identity_role("reviewer", RolePolicyList=[inline("Other", [allow("s3:GetObject")])]),
        ],
        entry(
            MANAGED, "global", [{"Arn": AWS_POLICY, "Document": {"Statement": allow("s3:Get*")}}]
        ),
    )
    _, summary, footer = tool("5.3")
    assert 'Identity "role/operator" | signals=1 | gaps=0' in summary
    assert 'Identity "role/reviewer" | signals=1 | gaps=0' in summary
    assert footer == set(tokens.values())

    _, detail, footer = tool("5.3", policy=AWS_POLICY)
    assert AWS_POLICY in detail and "Other" not in detail
    assert footer == {tokens[MANAGED]}
    _, detail, footer = tool("5.3", identity="operator")
    assert AWS_POLICY in detail and "Other" not in detail
    assert footer == set(tokens.values())
    assert "No matching rows" in tool("5.3", identity="reviewer", policy=AWS_POLICY)[1]


def test_family_filter_keeps_only_matching_iam_signals(saved):
    tool, _, tokens = saved(
        [
            identity_role(
                "operator",
                RolePolicyList=[
                    inline("Mixed", [allow("cloudtrail:StopLogging"), allow("ec2:DeleteFlowLogs")])
                ],
            ),
            identity_role(
                "network-only", RolePolicyList=[inline("Network", [allow("ec2:DeleteFlowLogs")])]
            ),
        ]
    )
    header, detail, footer = tool("5.9", family="logging")
    assert header == "Page 1 of 1"
    assert "cloudtrail:StopLogging" in detail
    assert "ec2:DeleteFlowLogs" not in detail and "network-only" not in detail
    assert footer == {tokens[AUTH]}
    assert "Unknown family" in tool("5.9", family="typo")[1]
    assert "No matching rows" in tool("5.9", identity="network-only", family="logging")[1]
    assert "only supported" in tool("5.3", family="logging")[1]


def test_summary_index_overflow_has_continuation_and_absolute_page_numbers(saved):
    tool, _, _ = saved(
        [
            identity_role(
                f"reporter-{n:03}", RolePolicyList=[inline("Observe", [allow("s3:GetObject")])]
            )
            for n in range(100)
        ]
    )
    _, first, _ = tool("5.2")
    assert "identities=100" in first
    assert "Summary continues" in first
    start, _ = later_pages(first, 'Identity "role/reporter-000"')
    assert start > 2
    assert '"identity": "reporter-000"' in tool("5.2", page=start)[1]
    tail = next(
        body
        for _, body, _ in (tool("5.2", page=p) for p in range(2, start))
        if 'Identity "role/reporter-099"' in body
    )
    last, _ = later_pages(tail, 'Identity "role/reporter-099"')
    assert '"identity": "reporter-099"' in tool("5.2", page=last)[1]
