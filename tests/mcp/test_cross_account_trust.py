import json
import re
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp import reading
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.mcp.test_permissions_limits import MANAGEMENT, ORG, SCPS, org, scp_chain, tokens
from tests.mcp.test_reading import (
    AUTH,
    NOW,
    call_tool,
    credential_pages,
    entry,
    evidence_footer,
    make_project,
    save_full_snapshot,
    untrusted_payload,
)
from tests.mcp.test_role_trust import LOCAL, PARTNER, PROVIDER, role, statement

FACT = "drystone.facts.iam.cross_account_trust:cross_account_trust"
STANDALONE = {"organization_id": None, "management_account_id": None}


def trust_context_project(
    base, statements, *, organization=(), complement_scope=None, role_arn=None
):
    project = make_project(language="es")
    directory = create_project(project, base=base)
    saved_role = role("Reader", {"Statement": statements})
    if role_arn is not None:
        saved_role["Arn"] = role_arn
    auth = entry(AUTH, "global", {"RoleDetailList": [saved_role]})
    initial = [auth] if complement_scope is not None else [auth, *organization]
    full = save_full_snapshot(directory, project, initial)
    sources = {item.key: full for item in initial}
    if complement_scope is not None:
        later = NOW + timedelta(seconds=1)
        name = save_full_snapshot(
            directory,
            project.model_copy(update=complement_scope),
            [item.model_copy(update={"collected_at": later}) for item in organization],
            kind="complement",
            parent=full,
            started_at=later,
        )
        sources.update({item.key: name for item in organization})
    assert "Phase started." in call_tool(base, project.slug, "phase_start", phase_id="phase-5")
    return project.slug, directory, sources


PEER_ALIAS = "external-account-a"


def read_cross_account(base, slug, sources):
    parts = []
    for body, footer in credential_pages(base, slug, "phase_facts", item_id="5.6", detail=True):
        assert body.startswith("Item 5.6 | Evidence status and facts\n"), body
        if match := re.search(r"Fact cross_account_trust \(part \d+\):\n", body):
            # The partner account is shown as its report alias; citations map it back.
            assert {token.replace(PEER_ALIAS, PARTNER) for token in footer} == tokens(sources)
            parts.append(body[match.end() :])
    assert parts, "No cross_account_trust fact for item 5.6"
    return json.loads("".join(parts)), len(parts)


def test_cited_classifications_and_federation_preserve_statement_scope(tmp_path):
    conditions = {"StringLike": {"ci.example.test:sub": "repo:example/*", "token": "my-token"}}
    declared = {"StringEquals": {"aws:PrincipalOrgID": org()["organization_id"]}}
    statements = [
        statement(
            {"AWS": [LOCAL, f"arn:aws:iam::{MANAGEMENT}:root", f"arn:aws:iam::{PARTNER}:role/CI"]},
            Condition=declared,
        ),
        statement(
            {"Federated": PROVIDER}, Action="sts:AssumeRoleWithWebIdentity", Condition=conditions
        ),
        statement("*", Condition={"UnknownOperator": {"example": "value"}}),
        statement({"AWS": MANAGEMENT}, Effect="Deny", Condition=declared),
        {"Effect": "Allow", "NotPrincipal": {"AWS": MANAGEMENT}, "NotAction": "sts:TagSession"},
        "unreadable statement",
        statement({"AWS": f"arn:aws-us-gov:iam::{LOCAL}:root"}),
    ]
    slug, directory, sources = trust_context_project(
        tmp_path, statements, organization=[entry(ORG, "global", org())], complement_scope={}
    )
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    result, pages = read_cross_account(tmp_path, slug, sources)

    assert pages > 1
    assert "effective access" in result["scope"]
    assert "public" not in json.dumps(result).lower()
    assert "my-token" not in json.dumps(result)
    assert "Statement[5]" in " ".join(result["gaps"][AUTH])
    (observed_role,) = result["roles"]
    assert observed_role["role_index"] == 0 and observed_role["evidence_key"] == AUTH
    named, federation, wildcard, deny, exclusion, foreign = observed_role["statements"]
    assert [row["statement_index"] for row in observed_role["statements"]] == [0, 1, 2, 3, 4, 6]
    assert named["declaration"] == "allow"
    assert named["condition"] == {"StringEquals": {"aws:PrincipalOrgID": "id de organización"}}
    same, manager, unknown = named["principals"]
    assert (same["classification"], same["classification_evidence_keys"]) == (
        "same-account",
        [AUTH],
    )
    assert (manager["classification"], manager["classification_evidence_keys"]) == (
        "within organization",
        [AUTH, ORG],
    )
    assert unknown["classification"] == "membership unverified"
    assert foreign["principals"][0]["classification"] == "membership unverified"
    (provider,) = federation["principals"]
    assert (provider["kind"], provider["value"], provider["attribution"]) == (
        "federated",
        PROVIDER,
        "unverified",
    )
    assert federation["condition"]["StringLike"] == {
        "ci.example.test:sub": "repo:example/*",
        "token": "[REDACTED]",
    }
    assert wildcard["principals"] == [{"kind": "wildcard", "value": "*"}]
    assert "Unsupported Condition" in " ".join(wildcard["gaps"])
    assert deny["declaration"] == "deny"
    assert deny["condition"] == {"StringEquals": {"aws:PrincipalOrgID": "id de organización"}}
    assert (exclusion["declaration"], exclusion["principal_field"], exclusion["action_field"]) == (
        "exclusion",
        "NotPrincipal",
        "NotAction",
    )
    for key, snapshot in sources.items():
        check = check_citation(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region="global")
        )
        assert check.exists and check.status is CollectionStatus.collected
    direct = list(credential_pages(tmp_path, slug, "read_evidence", fact=FACT, detail=True))
    assert all(footer == tokens(sources) for _, footer in direct)
    via_read = json.loads("".join(body for body, _ in direct))
    via_read.pop("name_disclosure", None)
    assert via_read == result
    assert "Page out of range" in call_tool(tmp_path, slug, "phase_facts", item_id="5.6", page=99)
    assert "5.6 | Cross-account and third-party trust | required | pending" in call_tool(
        tmp_path, slug, "phase_status"
    )
    assert not read_logbook(directory).findings()
    assert logbook.read_bytes() == before


@pytest.mark.parametrize(
    ("saved", "classification", "support", "gap"),
    [
        ([], "membership unverified", None, "not collected"),
        ([(ORG, None)], "membership unverified", None, "access_denied"),
        ([(ORG, {})], "membership unverified", None, "Malformed"),
        ([(ORG, STANDALONE)], "outside organizational scope", ORG, None),
        ([(ORG, STANDALONE), (SCPS, scp_chain())], "membership unverified", None, "conflict"),
        ([(ORG, org(PARTNER)), (SCPS, scp_chain())], "membership unverified", None, "conflict"),
        (
            [(ORG, {**org(), "account_id": PARTNER})],
            "membership unverified",
            None,
            "audited account",
        ),
        ([(SCPS, scp_chain(account_id=PARTNER))], "membership unverified", None, "audited account"),
        ([(SCPS, scp_chain())], "within organization", SCPS, None),
        ([(SCPS, scp_chain(chain=[]))], "membership unverified", None, "chain"),
        ([(ORG, STANDALONE), (SCPS, scp_chain(chain=[]))], "membership unverified", None, "chain"),
        ([(ORG, org(None)), (SCPS, scp_chain())], "within organization", SCPS, None),
        (
            [(SCPS, scp_chain(management_account_id=None, chain=[]))],
            "outside organizational scope",
            SCPS,
            None,
        ),
        ([(ORG, None), (SCPS, scp_chain())], "within organization", SCPS, "access_denied"),
    ],
)
def test_context_requires_consistent_saved_evidence(tmp_path, saved, classification, support, gap):
    slug, directory, sources = trust_context_project(
        tmp_path,
        [statement({"AWS": [LOCAL, MANAGEMENT]})],
        organization=[
            entry(key, "global", data, CollectionStatus.access_denied)
            if data is None
            else entry(key, "global", data)
            for key, data in saved
        ],
    )
    result, _ = read_cross_account(tmp_path, slug, sources)
    same, other = result["roles"][0]["statements"][0]["principals"]
    assert same["classification"] == "same-account"
    assert other["classification"] == classification
    assert other.get("classification_evidence_keys") == ([AUTH, support] if support else None)
    if gap:
        assert gap in json.dumps(result["gaps"])
    for key, data in saved:
        check = check_citation(
            directory, SnapshotCitation(snapshot=sources[key], key=key, region="global")
        )
        assert check.exists
        assert check.status is (
            CollectionStatus.access_denied if data is None else CollectionStatus.collected
        )


@pytest.mark.parametrize("scope", [{"account_id": PARTNER}, {"partition": "aws-us-gov"}])
def test_organization_origin_must_match_audited_scope(tmp_path, scope):
    slug, _, sources = trust_context_project(
        tmp_path,
        [statement({"AWS": MANAGEMENT})],
        organization=[entry(ORG, "global", org())],
        complement_scope=scope,
    )
    result, _ = read_cross_account(tmp_path, slug, sources)
    assert (
        result["roles"][0]["statements"][0]["principals"][0]["classification"]
        == "membership unverified"
    )
    assert "partition" in " ".join(result["gaps"][ORG])


@pytest.mark.parametrize(
    "role_arn", [f"arn:aws:iam::{PARTNER}:role/Reader", f"arn:aws-us-gov:iam::{LOCAL}:role/Reader"]
)
def test_role_owner_must_match_audited_scope(tmp_path, role_arn):
    slug, _, sources = trust_context_project(
        tmp_path,
        [statement({"AWS": [LOCAL, MANAGEMENT]})],
        organization=[entry(ORG, "global", org())],
        role_arn=role_arn,
    )
    result, _ = read_cross_account(tmp_path, slug, sources)
    assert result["roles"][0]["role_arn"] == role_arn.replace(PARTNER, "external-account-a")
    for principal in result["roles"][0]["statements"][0]["principals"]:
        assert principal["classification"] == "membership unverified"
        assert "Role owner" in principal["classification_reason"]
        assert "classification_evidence_keys" not in principal


def test_unverifiable_org_citation_and_auditor_statement_are_not_membership(tmp_path, monkeypatch):
    slug, directory, sources = trust_context_project(
        tmp_path, [statement({"AWS": MANAGEMENT})], organization=[entry(ORG, "global", org())]
    )
    claim = "The named account belongs to our organization."
    record_resolution(directory, "phase-5", "5.6", basis="auditor_declaration", conclusion=claim)
    before = (directory / "logbook.jsonl").read_bytes()
    original = reading.read_snapshot_entry
    monkeypatch.setattr(
        reading,
        "read_snapshot_entry",
        lambda path, cite: None if cite.key == ORG else original(path, cite),
    )
    sources.pop(ORG)

    result, _ = read_cross_account(tmp_path, slug, sources)
    assert (
        result["roles"][0]["statements"][0]["principals"][0]["classification"]
        == "membership unverified"
    )
    assert "could not be verified" in " ".join(result["gaps"][ORG])
    assert claim not in json.dumps(result)
    status = call_tool(tmp_path, slug, "phase_status")
    assert "auditor declaration" in status
    logbook = call_tool(tmp_path, slug, "logbook_read", item_id="5.6")
    assert "auditor declaration" in logbook and claim in logbook
    summary, *footer = evidence_footer(call_tool(tmp_path, slug, "phase_facts", detail=True))
    assert tokens(sources).issubset(footer)
    assert json.loads(untrusted_payload(summary))["cross_account_trust"] == result
    assert (directory / "logbook.jsonl").read_bytes() == before
