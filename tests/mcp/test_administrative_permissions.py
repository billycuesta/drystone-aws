import json
import re
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    NOW,
    call_tool,
    entry,
    evidence_footer,
    identity_user,
    make_project,
    save_full_snapshot,
    untrusted_payload,
)

FACT = "drystone.facts.iam.administrative_permissions:administrative_permissions"
AUTH = "iam/authorization_details"
MANAGED = "iam/managed_policy_documents"
ORG = "organizations/organization"
SCPS = "organizations/effective_scps"
ACCOUNT = "123456789012"
OWNER = "111122223333"
ACTION = "iam:ListAccountAliases"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/AliasBoundary"
BROAD = {"Effect": "Allow", "Action": "*", "Resource": "*"}
DENY = {"Effect": "Deny", "Action": ACTION, "Resource": "*"}
ACCOUNT_CONDITION = {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}}


def document(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def inline(name, *statements):
    return {"PolicyName": name, "PolicyDocument": document(*statements)}


def auth(*users, groups=(), policies=()):
    return {
        "UserDetailList": list(users),
        "GroupDetailList": list(groups),
        "RoleDetailList": [],
        "Policies": list(policies),
    }


def org(manager):
    return {"organization_id": "o-abcdefghij", "management_account_id": manager}


def scp(statement):
    return {
        "account_id": ACCOUNT,
        "management_account_id": OWNER,
        "chain": [
            {
                "TargetId": ACCOUNT,
                "Type": "ACCOUNT",
                "Policies": [
                    {"Id": "p-restrict", "Name": "AliasRestriction", "Content": document(statement)}
                ],
            },
            {
                "TargetId": "r-abcd",
                "Type": "ROOT",
                "Policies": [{"Id": "p-FullAWSAccess", "Content": document(BROAD)}],
            },
        ],
    }


def started_project(base, authorization, *, org_context=None, limits=None, complement=()):
    project = make_project(language="es")
    directory = create_project(project, base=base)
    entries = [entry(AUTH, "global", authorization)]
    if org_context is not None:
        entries.append(entry(ORG, "global", org_context))
    if limits is not None:
        entries.append(limits)
    full = save_full_snapshot(directory, project, entries)
    tokens = {f"[[evidence:{full}/{item.key}@global]]" for item in entries}
    if complement:
        later = NOW + timedelta(seconds=1)
        snapshot = save_full_snapshot(
            directory,
            project,
            [item.model_copy(update={"collected_at": later}) for item in complement],
            kind="complement",
            parent=full,
            started_at=later,
        )
        tokens.update(f"[[evidence:{snapshot}/{item.key}@global]]" for item in complement)
    assert "Phase started." in call_tool(base, project.slug, "phase_start", phase_id="phase-5")
    return project.slug, directory, tokens


def read_admin(base, slug, tokens):
    parts, page, total = [], 1, 1
    while page <= total:
        output = call_tool(base, slug, "phase_facts", item_id="5.1", page=page, detail=True)
        assert output.startswith(f"Page {page} of "), output
        assert len(output) <= 4096
        payload, *footer = evidence_footer(output)
        header, block = payload.split("\n", 1)
        total = int(header.rsplit(" ", 1)[1])
        body = untrusted_payload(block)
        assert body.startswith("Item 5.1 | Evidence status and facts")
        if match := re.search(r"Fact administrative_permissions \(part \d+\):\n", body):
            parts.append(body[match.end() :])
            assert set(footer) == tokens
        page += 1
    assert parts, "No administrative permissions fact in the MCP result"
    return json.loads("".join(parts))


@pytest.mark.parametrize(
    "control",
    [
        "restrictive",
        "management",
        "standalone",
        "denied",
        "missing",
        "unsupported",
        "unfixed",
        "nonmatching",
        "allow-only",
        "exclusion",
        "malformed",
        "conflict",
    ],
)
def test_same_cited_grant_is_independent_of_scp_coverage(tmp_path, control):
    user = identity_user("reviewer", GroupList=["Reviewers"])
    group = {"GroupName": "Reviewers", "GroupPolicyList": [inline("BroadReview", BROAD)]}
    context = (
        None
        if control == "missing"
        else org(ACCOUNT if control in {"management", "conflict"} else OWNER)
    )
    if control == "standalone":
        context = {"organization_id": None, "management_account_id": None}
    limits = None
    conditions = {
        "restrictive": ACCOUNT_CONDITION,
        "unsupported": {"ExampleOperator": {"aws:SourceIp": "192.0.2.1"}},
        "unfixed": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
        "nonmatching": {"StringEquals": {"aws:PrincipalAccount": OWNER}},
    }
    if control in conditions:
        limits = entry(SCPS, "global", scp({**DENY, "Condition": conditions[control]}))
    elif control == "allow-only":
        limits = entry(SCPS, "global", scp({**BROAD, "Action": "iam:GetUser"}))
    elif control in {"management", "standalone", "denied"}:
        limits = entry(SCPS, "global", None, CollectionStatus.access_denied)
    elif control == "exclusion":
        limits = entry(
            SCPS, "global", scp({"Effect": "Deny", "NotAction": "iam:GetUser", "Resource": "*"})
        )
    elif control == "malformed":
        chain = scp(DENY)
        chain["chain"][1]["Policies"][0]["Content"] = "null"
        limits = entry(SCPS, "global", chain)
    elif control == "conflict":
        limits = entry(SCPS, "global", scp(DENY))
    slug, directory, tokens = started_project(
        tmp_path, auth(user, groups=[group]), org_context=context, limits=limits
    )
    before = read_logbook(directory).entries

    fact = read_admin(tmp_path, slug, tokens)

    assert fact["administrative_scope"] == "observed"
    (row,) = fact["identities"]
    (grant,) = row["administrative_grants"]
    assert (grant["policy"], grant["route"], grant["via_group"]) == (
        "BroadReview",
        "group",
        "Reviewers",
    )
    assert grant["document"]["evidence_key"] == AUTH
    assert grant["observation"] == "readable administrative grant"
    assert row["identity_arn"] == user["Arn"]
    assert row["effective_administration"]["status"] == "inconclusive"
    request = row["evaluated_request"]
    assert (request["action"], request["resource"]) == (ACTION, "*")
    assert request["grant_observation"] == "grant observed"
    (basis,) = request["matching_grants"]
    assert (basis["policy"], basis["via_group"], basis["evidence_key"], basis["statement"]) == (
        "BroadReview",
        "Reviewers",
        AUTH,
        1,
    )
    scps = fact["service_control_policies"]
    if control == "restrictive":
        assert scps["applicability"] == "applicable"
        assert request["status"] == "explicitly denied"
        (block,) = request["explicit_denials"]
        assert (block["layer"], block["policy"], block["evidence_key"], block["target_id"]) == (
            "SCP",
            "p-restrict",
            SCPS,
            ACCOUNT,
        )
        assert block["conditions"] == ACCOUNT_CONDITION
        assert request["context"]["aws:PrincipalAccount"] == ACCOUNT
    else:
        assert request["status"] == "inconclusive"
        assert request["explicit_denials"] == []
        reasons = " ".join(scps["reasons"] + row["effective_administration"]["reasons"])
        if control in {"management", "standalone"}:
            assert scps["applicability"] == "not applicable"
            assert ("management account" if control == "management" else "standalone") in reasons
        elif control in {"unsupported", "unfixed", "nonmatching", "allow-only", "exclusion"}:
            assert scps["applicability"] == "applicable"
            reason = {
                "unsupported": "Deny unresolved (unsupported condition operator ExampleOperator)",
                "unfixed": "condition context for aws:RequestedRegion was not established",
                "nonmatching": "Deny did not match this request",
                "allow-only": "Allow coverage was not evaluated",
                "exclusion": "unsupported statement fields or exclusion selectors",
            }[control]
            assert reason in reasons
        elif control == "malformed":
            assert scps["applicability"] == "applicable" and scps["coverage"] == "partial"
            assert scps["policies"][1]["document"]["status"] == "malformed"
            assert "SCP applicability or policy coverage is unresolved" in reasons
        elif control == "conflict":
            assert scps["applicability"] == "unknown"
            assert "conflict" in reasons
        else:
            assert scps["applicability"] == "unknown"
            assert ("access_denied" if control == "denied" else "not collected") in reasons
    assert read_logbook(directory).entries == before
    assert "5.1 | Administrative permissions | required | pending" in call_tool(
        tmp_path, slug, "phase_status"
    )


def test_boundary_block_is_not_absent_grant_and_cites_its_saved_policy(tmp_path):
    boundary = {
        "PermissionsBoundaryArn": BOUNDARY,
        "PermissionsBoundaryType": "PermissionsBoundaryPolicy",
    }
    local = {
        "Arn": BOUNDARY,
        "DefaultVersionId": "v2",
        "PolicyVersionList": [
            {"VersionId": "v1", "Document": document(BROAD)},
            {"VersionId": "v2", "Document": document(DENY, {**DENY, "Action": "iam:ListUsers"})},
        ],
    }
    reviewer = identity_user(
        "reviewer", AttachedManagedPolicies=[{"PolicyArn": ADMIN}], PermissionsBoundary=boundary
    )
    other = identity_user(
        "other",
        UserPolicyList=[
            inline("UserRead", {"Effect": "Allow", "Action": "iam:GetUser", "Resource": "*"})
        ],
    )
    slug, _, tokens = started_project(
        tmp_path,
        auth(reviewer, other, policies=[local]),
        complement=[entry(MANAGED, "global", [{"Arn": ADMIN, "Document": document(BROAD)}])],
    )

    fact = read_admin(tmp_path, slug, tokens)

    rows = {row["identity"]: row for row in fact["identities"]}
    assert rows["reviewer"]["administrative_grants"][0]["document"]["evidence_key"] == MANAGED
    request = rows["reviewer"]["evaluated_request"]
    assert request["grant_observation"] == "grant observed"
    assert request["status"] == "explicitly denied"
    (block,) = request["explicit_denials"]
    assert (block["policy"], block["layer"], block["evidence_key"], block["conditions"]) == (
        BOUNDARY,
        "permissions boundary",
        AUTH,
        {},
    )
    assert rows["reviewer"]["effective_administration"]["status"] == "inconclusive"
    other_request = rows["other"]["evaluated_request"]
    assert other_request["grant_observation"] == "no grant observed"
    assert other_request["matching_grants"] == []
    assert other_request["status"] != "explicitly denied"
    text, *footer = evidence_footer(
        call_tool(tmp_path, slug, "read_evidence", fact=FACT, detail=True)
    )
    assert BOUNDARY in text and ADMIN in text
    assert set(footer) == tokens


def make_uncitable(directory, base, tokens, key):
    token = next(token for token in tokens if f"/{key}@" in token)
    snapshot = token.removeprefix("[[evidence:").split("/", 1)[0]
    path = directory / "snapshots" / snapshot / "evidence" / key / "global.json"
    external = base / "uncitable-source.json"
    path.rename(external)
    path.symlink_to(external)
    return tokens - {token}


def test_uncitable_scp_does_not_hide_independent_grant_or_produce_a_denial(tmp_path):
    reviewer = identity_user("reviewer", UserPolicyList=[inline("BroadReview", BROAD)])
    slug, directory, tokens = started_project(
        tmp_path,
        auth(reviewer),
        org_context=org(OWNER),
        limits=entry(SCPS, "global", scp(DENY)),
    )
    tokens = make_uncitable(directory, tmp_path, tokens, SCPS)

    fact = read_admin(tmp_path, slug, tokens)

    (row,) = fact["identities"]
    (grant,) = row["administrative_grants"]
    assert grant["policy"] == "BroadReview" and grant["document"]["evidence_key"] == AUTH
    assert row["evaluated_request"]["explicit_denials"] == []
    assert fact["service_control_policies"]["applicability"] == "unknown"
    assert "could not be verified" in " ".join(fact["service_control_policies"]["reasons"])
    for args in ({"fact": FACT}, {}):
        tool = "read_evidence" if args else "phase_facts"
        text, *footer = evidence_footer(call_tool(tmp_path, slug, tool, **args))
        assert "BroadReview" in text and "p-restrict" not in text
        assert set(footer) == tokens


def test_known_admin_attachment_survives_uncitable_policy_body(tmp_path):
    reviewer = identity_user("reviewer", AttachedManagedPolicies=[{"PolicyArn": ADMIN}])
    slug, directory, tokens = started_project(
        tmp_path,
        auth(reviewer),
        complement=[entry(MANAGED, "global", [{"Arn": ADMIN, "Document": document(BROAD)}])],
    )
    fact = read_admin(tmp_path, slug, make_uncitable(directory, tmp_path, tokens, MANAGED))

    assert fact["administrative_scope"] == "observed"
    (row,) = fact["identities"]
    (grant,) = row["administrative_grants"]
    assert grant["policy"] == ADMIN and grant["assignment_evidence"] == AUTH
    assert grant["document"]["status"] == "unavailable"
    assert "could not be verified" in grant["document"]["reason"]
    assert grant["observation"] == "AWS-managed administrative policy attachment"
    assert row["evaluated_request"]["grant_observation"] == "unknown"
    assert row["effective_administration"]["status"] == "inconclusive"
