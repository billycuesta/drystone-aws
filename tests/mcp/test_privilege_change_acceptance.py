"""Accept the offline 5.4 review through MCP using only saved policy declarations."""

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, read_snapshot_entry
from drystone.logbook.store import append
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.mcp.test_permissions_limits import ORG, SCPS, boundary, org, scp_chain
from tests.mcp.test_reading import (
    AUTH,
    MANAGED,
    NOW,
    call_tool,
    entry,
    evidence_footer,
    identity_role,
    identity_user,
    make_project,
    save_full_snapshot,
    untrusted_payload,
)

PHASE = "phase-5"
POINT = "5.4"
FACT = "drystone.facts.iam.privilege_change:privilege_change"
CURRENT = ("5.1", "5.2", "5.3", POINT, "5.5", "5.6", "5.7", "5.8", "5.9", "5.10")
HISTORICAL = ("5.1", "5.2", "5.3", "5.5", "5.6", "5.7", "5.8")
PENDING = "5.4 | Privilege escalation | required | pending | -"
TITLES = {
    "en": ("Permissions", "Privilege escalation"),
    "es": ("Permisos", "Escalada de privilegios"),
}

DIRECT = "arn:aws:iam::aws:policy/ExamplePolicyReview"
UNSAVED = "arn:aws:iam::aws:policy/ExampleUnsavedDocument"
BOUNDARY = "arn:aws:iam::aws:policy/ExampleReviewBoundary"
SCOPE = "arn:aws:iam::123456789012:policy/review/*"
PROTECTED = SCOPE.replace("*", "protected")
ACTION = "iam:SetDefaultPolicyVersion"
CONDITION = {"StringEquals": {"aws:PrincipalTag/Team": "policy-review"}}
GRANT = {"Effect": "Allow", "Action": ACTION, "Resource": SCOPE, "Condition": CONDITION}
RESTRICTION = {**GRANT, "Effect": "Deny", "Resource": PROTECTED}


@pytest.fixture(params=["en", "es"])
def review(tmp_path, request):
    project = make_project(language=request.param)
    directory = create_project(project, base=tmp_path)

    def tool(name, **arguments):
        return call_tool(tmp_path, project.slug, name, **arguments)

    return project, directory, tool


def test_phase_start_keeps_the_full_snapshot_gate_and_localizes_the_checklist(review):
    project, directory, tool = review
    inventory_at = NOW - timedelta(days=2)
    unreadable_at = NOW - timedelta(days=1)
    logbook = directory / "logbook.jsonl"

    def refuse_start():
        # The guarded append may initialize an empty file; it must not record a phase start.
        before = logbook.read_bytes() if logbook.exists() else b""
        assert "phase 5 requires a readable full snapshot" in tool("phase_start", phase_id=PHASE)
        assert "No active phase." in tool("phase_status")
        assert (logbook.read_bytes() if logbook.exists() else b"") == before

    refuse_start()
    save_full_snapshot(directory, project, (), kind="inventory", started_at=inventory_at)
    refuse_start()
    damaged = save_full_snapshot(directory, project, (), started_at=unreadable_at)
    (directory / "snapshots" / damaged / "manifest.json").write_text("{invalid", encoding="utf-8")
    refuse_start()

    # The readable full capture is enough even without any IAM evidence.
    save_full_snapshot(directory, project, ())
    started = tool("phase_start", phase_id=PHASE)
    assert "Phase started." in started
    for output in (started, tool("phase_status", phase_id=PHASE)):
        assert "phase-5: Permissions" in output and "Required progress: 0/10" in output
        assert PENDING in output
        items = re.findall(r"^(5\.\d+) \| .* \| required \| pending \| -$", output, re.M)
        assert tuple(items) == CURRENT
    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    title, item_title = TITLES[project.language]
    assert state["project"]["language"] == project.language
    assert state["phase"]["title"] == title and state["phase"]["total"] == 10
    assert [(row["id"], row["required"], row["state"]) for row in state["phase"]["items"]] == [
        (item, True, "pending") for item in CURRENT
    ]
    assert next(row for row in state["phase"]["items"] if row["id"] == POINT)["title"] == item_title


def _save_capture(directory, project, case):
    authorization = {
        "UserDetailList": [
            identity_user(
                "direct-reviewer",
                AttachedManagedPolicies=[{"PolicyArn": DIRECT}],
                PermissionsBoundary=boundary(BOUNDARY),
            ),
            identity_user("group-reviewer", GroupList=["policy-reviewers"]),
            identity_user(
                "reader",
                UserPolicyList=[
                    {
                        "PolicyName": "ReadPolicyMetadata",
                        "PolicyDocument": {"Statement": {**GRANT, "Action": "iam:GetPolicy"}},
                    }
                ],
                AttachedManagedPolicies=[{"PolicyArn": UNSAVED}],
            ),
        ],
        "GroupDetailList": [
            {
                "GroupName": "policy-reviewers",
                "GroupPolicyList": [
                    {"PolicyName": "GroupReview", "PolicyDocument": {"Statement": GRANT}}
                ],
            }
        ],
        "RoleDetailList": [
            identity_role(
                "trust-only",
                AssumeRolePolicyDocument={
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                    }
                },
            )
        ],
        "Policies": [],
    }
    organization = (
        org()
        if case != "standalone"
        else {
            "organization_id": None,
            "management_account_id": None,
        }
    )
    primary = [entry(AUTH, "global", authorization), entry(ORG, "global", organization)]
    full = save_full_snapshot(directory, project, primary)
    later = NOW + timedelta(days=1)
    extra = [
        entry(
            MANAGED,
            "global",
            [
                {"Arn": DIRECT, "Document": {"Statement": GRANT}},
                {"Arn": BOUNDARY, "Document": {"Statement": [GRANT, RESTRICTION]}},
            ],
        )
    ]
    if case == "scoped":
        chain = scp_chain()
        chain["chain"][1]["Policies"][0]["Content"] = {"Statement": RESTRICTION}
        extra.append(entry(SCPS, "global", chain))
    elif case == "denied":
        extra.append(entry(SCPS, "global", None, CollectionStatus.access_denied))
    elif case == "malformed":
        extra.append(entry(SCPS, "global", []))
    extra = [source.model_copy(update={"collected_at": later}) for source in extra]
    complement = save_full_snapshot(
        directory, project, extra, kind="complement", parent=full, started_at=later
    )
    return {(full, source.key): source for source in primary} | {
        (complement, source.key): source for source in extra
    }


def _read_fact(tool, directory: Path, sources, name, **selector):
    page = total = 1
    chunks, bodies = [], []
    expected = {f"[[evidence:{snapshot}/{key}@global]]" for snapshot, key in sources}
    seen = set()
    while page <= total:
        output = tool(name, page=page, detail=True, **selector)
        assert len(output) <= 4096
        payload, *footer = evidence_footer(output)
        header, block = payload.split("\n", 1)
        match = re.fullmatch(rf"Page {page} of (\d+)", header)
        assert match, output
        if page == 1:
            total = int(match[1])
            assert total >= 1 and (name != "phase_facts" or total > 1), output
        else:
            assert int(match[1]) == total
        body = untrusted_payload(block)
        bodies.append(body)
        if name == "phase_facts":
            assert body.startswith("Item 5.4 | Evidence status and facts\n")
            parts = re.split(r"\nFact privilege_change \(part \d+\):\n", body)[1:]
        else:
            parts = [body]
        if parts:
            assert set(footer) == expected
        else:
            assert set(footer) <= expected
        chunks.extend(parts)
        seen.update(footer)
        page += 1
    assert seen == expected
    for token in seen:
        origin, key, region = re.fullmatch(r"\[\[evidence:([^/]+)/(.+)@([^@]+)\]\]", token).groups()
        citation = SnapshotCitation(snapshot=origin, key=key, region=region)
        assert read_snapshot_entry(directory, citation) == sources[origin, key], token
    assert "Page out of range" in tool(name, page=page, **selector)
    return json.loads("".join(chunks)), "\n".join(bodies)


def _assert_scope(statement, resource):
    assert statement["action_scope"] == {"field": "Action", "values": [ACTION]}
    assert statement["resource_scope"] == {"field": "Resource", "values": [resource]}
    assert statement["condition"] == CONDITION


@pytest.mark.parametrize("case", ["scoped", "standalone", "missing", "denied", "malformed"])
def test_saved_policy_review_keeps_grants_limits_and_unknowns_separate(review, case):
    project, directory, tool = review
    sources = _save_capture(directory, project, case)
    assert PENDING in tool("phase_start", phase_id=PHASE)
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    fact, body = _read_fact(tool, directory, sources, "phase_facts", item_id=POINT)
    by_name, _ = _read_fact(tool, directory, sources, "read_evidence", fact=FACT)
    by_name.pop("name_disclosure", None)
    assert by_name == fact
    assert fact["coverage"] == "partial"  # An attachment has no saved body.
    assert fact["observation"] == "privilege-change risk signal observed"
    assert "effective permissions are not evaluated" in fact["scope"]
    assert "Role trust is configuration context only" in fact["scope"]
    assert all(row["identity"] != "trust-only" for row in fact["assignments"])
    signals = {row["identity"]: row for row in fact["assignments"] if row["signals"]}
    assert set(signals) == {"direct-reviewer", "group-reviewer"}
    direct, group = signals["direct-reviewer"], signals["group-reviewer"]
    assert (direct["route"], direct["policy"]) == ("direct", DIRECT)
    assert (group["route"], group["via_group"], group["policy"]) == (
        "group",
        "policy-reviewers",
        "GroupReview",
    )
    for row, document_key in ((direct, MANAGED), (group, AUTH)):
        assert row["assignment_evidence"] == AUTH
        assert row["document"] == {"status": "readable", "evidence_key": document_key}
        assert row["effective_scope"] == "unconfirmed"
        (grant,) = row["signals"]
        _assert_scope(grant, SCOPE)

    reader = {row["policy"]: row for row in fact["assignments"] if row["identity"] == "reader"}
    assert reader["ReadPolicyMetadata"]["observation"] == "not observed in the reviewed evidence"
    assert reader["ReadPolicyMetadata"]["document"]["status"] == "readable"
    assert reader[UNSAVED]["assignment_evidence"] == AUTH
    assert reader[UNSAVED]["observation"] == "unknown"
    assert reader[UNSAVED]["document"]["status"] == "unavailable"

    limit = next(
        row for row in fact["permissions_boundaries"] if row["identity"] == direct["identity"]
    )
    assert limit["policy_arn"] == BOUNDARY and limit["attachment_evidence"] == AUTH
    assert limit["document"] == {"status": "readable", "evidence_key": MANAGED}
    assert limit["coverage"] == "readable"
    allowed, denied = limit["statements"]
    assert (allowed["effect"], denied["effect"]) == ("Allow", "Deny")
    _assert_scope(allowed, SCOPE)
    _assert_scope(denied, PROTECTED)

    scps = fact["service_control_policies"]
    reasons = " ".join(scps["reasons"]).lower()
    if case == "scoped":
        assert (scps["applicability"], scps["coverage"]) == ("applicable", "complete")
        restriction = next(row for row in scps["policies"] if row["policy_id"] == "p-restrict1")
        assert restriction["document"] == {"status": "readable", "evidence_key": SCPS}
        (statement,) = restriction["statements"]
        assert statement["effect"] == "Deny"
        _assert_scope(statement, PROTECTED)
    elif case == "standalone":
        assert (scps["applicability"], scps["coverage"]) == ("not applicable", "not needed")
        assert scps["context_evidence"] == [ORG] and not scps["coverage_evidence"]
        assert "verifies a standalone account" in reasons and not scps["policies"]
    else:
        assert (scps["applicability"], scps["coverage"]) == ("unknown", "unknown")
        assert scps["context_evidence"] == [ORG] and not scps["policies"]
        assert {"missing": "not collected", "denied": "access_denied", "malformed": "malformed"}[
            case
        ] in reasons
        assert (SCPS in scps["coverage_evidence"]) == (case != "missing")
        status = {
            "missing": "not collected",
            "denied": "global | access_denied",
            "malformed": "global | collected",
        }[case]
        assert f"{SCPS} | {status}" in body

    # Negative checks guard the review contract without embedding a recipe in the fixture.
    assert not re.search(
        r"escalation[ _-]+paths?\b|step[ _-]+sequences?\b|\bstep\s+\d+\b|"
        r"\bcan(?:not)? escalate\b|\b(?:is|is not) (?:an )?effective admin(?:istrator)?\b|"
        r'\beffective[ _-]+(?:access|scope|permissions)"?\s*[:=]\s*"?'
        r"(?:allowed|denied|confirmed)\b",
        body,
        re.IGNORECASE,
    )
    assert logbook.read_bytes() == before
    assert PENDING in tool("phase_status", phase_id=PHASE)
    assert logbook.read_bytes() == before


def test_seven_item_closure_is_preserved_until_explicit_reopen(review):
    project, directory, tool = review
    sources = _save_capture(directory, project, "standalone")
    append(directory, {"type": "phase_started", "phase_id": PHASE})
    limitations = ("5.6", "5.8")
    for item in HISTORICAL:
        if item not in limitations:
            record_resolution(
                directory,
                PHASE,
                item,
                "reviewed",
                basis="auditor_declaration",
                conclusion="Historical review",
            )
    append(
        directory, {"type": "phase_closed", "phase_id": PHASE, "declared_limitations": limitations}
    )
    logbook = directory / "logbook.jsonl"
    historical = logbook.read_bytes()
    closure_line = "Last closure — declared limitations: 5.6, 5.8"

    status = tool("phase_status", phase_id=PHASE)
    assert "Status: closed" in status and closure_line in status
    assert "already started or closed" in tool("phase_start", phase_id=PHASE)
    _read_fact(tool, directory, sources, "phase_facts", item_id=POINT)
    assert logbook.read_bytes() == historical

    assert tool("phase_reopen", phase_id=PHASE) == "phase-5 reopened"
    reopened = logbook.read_bytes()
    assert reopened.startswith(historical)
    (line,) = reopened[len(historical) :].splitlines()
    event = json.loads(line)
    assert (event["type"], event["phase_id"]) == ("phase_reopened", PHASE)
    status = tool("phase_status", phase_id=PHASE)
    assert "Status: in_progress" in status and closure_line in status
    assert (
        "Required progress: 5/10" in status and "Required open: 5.4, 5.6, 5.8, 5.9, 5.10" in status
    )
    assert PENDING in status
    _read_fact(tool, directory, sources, "phase_facts", item_id=POINT)
    assert logbook.read_bytes() == reopened
