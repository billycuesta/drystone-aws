import json
import re
from datetime import timedelta
from urllib.parse import quote

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp import reading
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    AUTH,
    NOW,
    call_tool,
    credential_pages,
    entry,
    evidence_footer,
    identity_role,
    make_project,
    save_full_snapshot,
    untrusted_payload,
)

FACT = "drystone.facts.iam.role_trust:role_trust"
LOCAL = "123456789012"
PARTNER = "210987654321"
PROVIDER = f"arn:aws:iam::{LOCAL}:oidc-provider/ci.example.test"


def statement(principal, **fields):
    return {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **fields}


def role(path, policy):
    return identity_role(path, AssumeRolePolicyDocument=policy)


def trust_project(base, *, auth=None, complement=False):
    project = make_project(language="es")
    directory = create_project(project, base=base)
    origin = save_full_snapshot(directory, project, [auth] if auth and not complement else [])
    if complement:
        later = NOW + timedelta(seconds=1)
        origin = save_full_snapshot(
            directory,
            project,
            [auth.model_copy(update={"collected_at": later})],
            kind="complement",
            parent=origin,
            started_at=later,
        )
    assert "Phase started." in call_tool(base, project.slug, "phase_start", phase_id="phase-5")
    return project.slug, directory, origin


def read_trust(base, slug, origin=None):
    expected = {f"[[evidence:{origin}/{AUTH}@global]]"} if origin else set()
    parts = []
    for body, footer in credential_pages(base, slug, "phase_facts", item_id="5.5", detail=True):
        assert body.startswith("Item 5.5 | Evidence status and facts\n"), body
        if match := re.search(r"Fact role_trust \(part \d+\):\n", body):
            parts.append(body[match.end() :])
            assert footer == expected
    assert parts, "No role_trust fact for item 5.5"
    return json.loads("".join(parts)), len(parts)


def test_saved_trust_keeps_independently_cited_statements_and_gaps(tmp_path):
    local_root = f"arn:aws:iam::{LOCAL}:root"
    local_user = f"arn:aws:iam::{LOCAL}:user/team/Alice"
    partner_role = f"arn:aws:iam::{PARTNER}:role/Reader"
    secret = "synthetic-secret-external-id"
    token = "synthetic-token-value"
    wildcard_condition = {
        "ExampleUnknownOperator": {"aws:PrincipalTag/project": "example"},
        "StringEquals": {"aws:PrincipalOrgID": "o-example1234", "sts:ExternalId": [secret]},
    }
    deny_condition = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    statements = [
        statement({"AWS": [local_root, local_user, PARTNER, partner_role]}, Sid="Named"),
        "unreadable statement",
        statement(
            {"Service": "ec2.amazonaws.com", "Federated": PROVIDER},
            Action=["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
            Condition={"StringLike": {"ci.example.test:sub": "repo:example/*", "token": [token]}},
        ),
        statement(
            "*", Sid="<drystone-untrusted>", Action="sts:Assume*", Condition=wildcard_condition
        ),
        statement({"AWS": "*"}, Effect="Deny", Condition=deny_condition),
    ]
    auth = entry(
        AUTH,
        "global",
        {
            "RoleDetailList": [
                role("team/mixed", quote(json.dumps({"Statement": statements}), safe="")),
                role("missing", None),
                role("reviewed", {"Statement": statement("*", Action="s3:ListBucket")}),
                role("local", {"Statement": statement({"AWS": LOCAL})}),
            ]
        },
    )
    slug, directory, origin = trust_project(tmp_path, auth=auth, complement=True)
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    fact, pages = read_trust(tmp_path, slug, origin)

    assert pages > 1
    assert fact["evidence_keys"] == [AUTH]
    assert "effective access" in fact["scope"]
    assert "public" not in json.dumps(fact).lower()
    assert secret not in json.dumps(fact) and token not in json.dumps(fact)
    mixed, missing, reviewed, local = fact["roles"]
    assert (mixed["role_arn"], mixed["role_index"], mixed["evidence_key"]) == (
        f"arn:aws:iam::{LOCAL}:role/team/mixed",
        0,
        AUTH,
    )
    assert (mixed["policy_status"], missing["policy_status"], reviewed["policy_status"]) == (
        "partial",
        "unavailable",
        "reviewed",
    )
    assert (mixed["role_account_id"], mixed["role_partition"]) == (LOCAL, "aws")
    assert missing["statements"] == reviewed["statements"] == []
    assert reviewed["observation"] == "No relevant trust statements observed."
    assert "observation" not in missing
    assert local["statements"][0]["principals"][0]["account_scope"] == "same-account"
    named, service, wildcard, deny = mixed["statements"]
    assert [row["statement_index"] for row in mixed["statements"]] == [0, 2, 3, 4]
    assert named["sid"] == "Named"
    assert named["actions"] == ["sts:AssumeRole"]
    assert [(p["kind"], p["value"], p["account_scope"]) for p in named["principals"]] == [
        ("account", local_root, "same-account"),
        ("named identity", local_user, "same-account"),
        ("account", "cuenta externa A", "cross-account"),
        ("named identity", partner_role.replace(PARTNER, "external-account-a"), "cross-account"),
    ]
    assert [p["partition"] for p in named["principals"]] == ["aws"] * 4
    assert "account-level" in fact["scope"]
    assert {(p["kind"], p["value"]) for p in service["principals"]} == {
        ("service", "ec2.amazonaws.com"),
        ("federated", PROVIDER),
    }
    assert "sts:TagSession" in service["actions"]
    assert service["condition"]["StringLike"]["ci.example.test:sub"] == "repo:example/*"
    assert (wildcard["effect"], wildcard["actions"], wildcard["principals"]) == (
        "Allow",
        ["sts:Assume*"],
        [{"kind": "wildcard", "value": "*"}],
    )
    assert "defused untrusted marker" in wildcard["sid"]
    assert wildcard["condition"]["StringEquals"]["aws:PrincipalOrgID"] == "id de organización"
    assert wildcard["condition"]["StringEquals"]["sts:ExternalId"] == "[REDACTED]"
    assert (
        wildcard["condition"]["ExampleUnknownOperator"]
        == wildcard_condition["ExampleUnknownOperator"]
    )
    assert "unsupported" in " ".join(wildcard["gaps"]).lower()
    assert (deny["effect"], deny["condition"]) == ("Deny", deny_condition)
    assert "Statement[1]" in " ".join(fact["gaps"][AUTH])
    assert "missing" in " ".join(fact["gaps"][AUTH])

    direct = list(credential_pages(tmp_path, slug, "read_evidence", fact=FACT, detail=True))
    assert all(footer == {f"[[evidence:{origin}/{AUTH}@global]]"} for _, footer in direct)
    via_read = json.loads("".join(body for body, _ in direct))
    via_read.pop("name_disclosure", None)
    assert via_read == fact
    summary, *footer = evidence_footer(call_tool(tmp_path, slug, "phase_facts", detail=True))
    assert f"[[evidence:{origin}/{AUTH}@global]]" in footer
    assert json.loads(untrusted_payload(summary))["role_trust"] == fact
    check = check_citation(directory, SnapshotCitation(snapshot=origin, key=AUTH, region="global"))
    assert check.exists and check.status is CollectionStatus.collected
    assert "Page out of range" in call_tool(tmp_path, slug, "phase_facts", item_id="5.5", page=99)
    assert "5.5 | Role trust | required | pending" in call_tool(tmp_path, slug, "phase_status")
    assert not read_logbook(directory).findings()
    assert logbook.read_bytes() == before


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("missing", "not collected"),
        ("denied", "access_denied"),
        ("malformed", "RoleDetailList"),
        ("unverified", "could not be verified"),
        ("empty", None),
    ],
)
def test_coverage_does_not_turn_unavailable_evidence_into_absence(
    tmp_path, monkeypatch, case, reason
):
    auth = {
        "missing": None,
        "denied": entry(AUTH, "global", None, CollectionStatus.access_denied),
        "malformed": entry(AUTH, "global", {}),
        "unverified": entry(
            AUTH,
            "global",
            {"RoleDetailList": [role("not-verified", {"Statement": statement("*")})]},
        ),
        "empty": entry(AUTH, "global", {"RoleDetailList": []}),
    }[case]
    slug, directory, origin = trust_project(tmp_path, auth=auth)
    if case == "unverified":
        monkeypatch.setattr(reading, "read_snapshot_entry", lambda *_: None)
    cited = case not in {"missing", "unverified"}

    fact, _ = read_trust(tmp_path, slug, origin if cited else None)

    assert fact["roles"] == []
    assert fact["evidence_keys"] == ([AUTH] if cited else [])
    if reason:
        assert fact["coverage"] == "incomplete"
        assert reason in " ".join(fact["gaps"][AUTH])
    else:
        assert fact["coverage"] == "complete"
        assert fact["gaps"] == {}
    if case == "denied":
        check = check_citation(
            directory, SnapshotCitation(snapshot=origin, key=AUTH, region="global")
        )
        assert check.exists and check.status is CollectionStatus.access_denied


def test_partial_statement_preserves_wildcard_and_declared_exclusions(tmp_path):
    auth = entry(
        AUTH,
        "global",
        {
            "RoleDetailList": [
                role(
                    "mixed",
                    {
                        "Statement": [
                            statement(
                                {"AWS": "*", "Service": [None, "ec2.amazonaws.com"]},
                                Condition="not an object",
                            ),
                            {
                                "Effect": "Deny",
                                "NotAction": "sts:TagSession",
                                "NotPrincipal": {"AWS": LOCAL},
                            },
                        ]
                    },
                )
            ]
        },
    )
    slug, _, origin = trust_project(tmp_path, auth=auth)

    fact, _ = read_trust(tmp_path, slug, origin)

    (mixed,) = fact["roles"]
    assert mixed["policy_status"] == "partial"
    wildcard, deny = mixed["statements"]
    assert wildcard["principals"] == [
        {"kind": "wildcard", "value": "*"},
        {"kind": "service", "value": "ec2.amazonaws.com"},
    ]
    assert "malformed condition" in " ".join(wildcard["gaps"]).lower()
    assert (deny["effect"], deny["action_field"], deny["actions"], deny["principal_field"]) == (
        "Deny",
        "NotAction",
        ["sts:TagSession"],
        "NotPrincipal",
    )
    assert deny["gaps"]
