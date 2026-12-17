"""Accept 5.9 through MCP using only declared permissions in synthetic saved snapshots."""

import asyncio
import json
import re
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, read_snapshot_entry
from drystone.logbook.store import append
from drystone.mcp.server import build_server
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.mcp.test_conduct import list_tool_names
from tests.mcp.test_permissions_limits import ORG, SCPS, boundary, org, scp_chain
from tests.mcp.test_privilege_change import attachment, authorization, inline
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
POINT = "5.9"
LABEL = "security_control_permissions"
FACT = f"drystone.facts.iam.{LABEL}:{LABEL}"
HISTORICAL = tuple(f"5.{n}" for n in range(1, 9))
CURRENT = (*HISTORICAL, POINT, "5.10")
PENDING = "5.9 | Security control permissions | required | pending | -"
TITLES = {
    "en": ("Permissions", "Security control permissions"),
    "es": ("Permisos", "Permisos sobre controles de seguridad"),
}
TRAILS = "cloudtrail/trail_log_groups"
BUCKETS = "s3/trail_destinations"
KEY_POLICIES = "kms/key_policies"
DIRECT = "arn:aws:iam::aws:policy/ExampleLoggingReview"
BOUNDARY = "arn:aws:iam::aws:policy/ExampleControlBoundary"
UNSAVED = "arn:aws:iam::aws:policy/ExampleUnavailable"
EXTERNAL = "arn:aws:iam::210987654321:role/external-audit"
OUTSIDE = "ap-south-2"
CONDITION = {"StringEquals": {"aws:PrincipalTag/Team": "audit"}}
LOG = {
    "Effect": "Allow",
    "Action": "logs:PutRetentionPolic?",
    "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:audit-example:*",
    "Condition": CONDITION,
}
DETECTION = {"Effect": "Allow", "Action": "config:PutConfigurationRecorder", "Resource": "*"}
NETWORK = {"Effect": "Allow", "Action": "ec2:ModifySecurityGroupRules", "Resource": "*"}
BROAD = {"Effect": "Allow", "Action": "*", "Resource": "*"}
LIMIT = {**LOG, "Effect": "Deny"}
BUCKET_DECLARATION = {
    "Effect": "Allow",
    "Principal": {"AWS": [EXTERNAL]},
    "Action": "s3:PutBucketVersioning",
    "Resource": "arn:aws:s3:::example-logs",
    # Widen the declaration so a compact fact page starts at an inline citation.
    "Condition": {
        "StringLike": {"aws:PrincipalTag/Team": [f"audit-team-{n:03}" for n in range(165)]}
    },
}
KEY_DECLARATION = {
    "Effect": "Allow",
    "Principal": {"AWS": EXTERNAL},
    "Action": "kms:PutKeyPolicy",
    "Resource": "*",
    "Condition": CONDITION,
}
LOCK = {
    "ObjectLockEnabled": "Enabled",
    "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 90}},
}
CITATION = re.compile(r"\[\[evidence:([^/]+)/([a-z0-9_/-]+)@([a-z0-9-]+)\]\]")


@pytest.fixture(params=["en", "es"])
def review(tmp_path, request):
    project = make_project(language=request.param)
    directory = create_project(project, base=tmp_path)

    def tool(name, **arguments):
        return call_tool(tmp_path, project.slug, name, **arguments)

    return project, directory, tool


def test_phase_start_keeps_the_gate_and_english_commands_with_localized_display(review, tmp_path):
    project, directory, tool = review
    names = asyncio.run(list_tool_names(build_server(project.slug, base=tmp_path)))
    assert {"phase_start", "phase_status", "phase_facts", "read_evidence", "phase_reopen"} <= names
    logbook = directory / "logbook.jsonl"

    def refuse_start():
        before = logbook.read_bytes() if logbook.exists() else b""
        assert "phase 5 requires a readable full snapshot" in tool("phase_start", phase_id=PHASE)
        assert "No active phase." in tool("phase_status")
        assert (logbook.read_bytes() if logbook.exists() else b"") == before

    refuse_start()
    save_full_snapshot(directory, project, (), kind="inventory", started_at=NOW - timedelta(days=2))
    refuse_start()
    damaged = save_full_snapshot(directory, project, (), started_at=NOW - timedelta(days=1))
    (directory / "snapshots" / damaged / "manifest.json").write_text("{invalid", encoding="utf-8")
    refuse_start()

    # A readable full manifest is sufficient even with no 5.9 evidence.
    save_full_snapshot(directory, project, ())
    started = tool("phase_start", phase_id=PHASE)
    assert "Phase started." in started
    for output in (started, tool("phase_status", phase_id=PHASE)):
        assert "phase-5: Permissions" in output and "Required progress: 0/10" in output
        assert PENDING in output
        assert "Which assigned IAM identity policies declare changes" in output
        assert TITLES["es"][1] not in output
        items = re.findall(r"^(5\.\d+) \| .* \| required \| pending \| -$", output, re.M)
        assert tuple(items) == CURRENT
    state = json.loads((directory / "mcp" / "ui_state.json").read_bytes())
    phase_title, item_title = TITLES[project.language]
    assert state["project"]["language"] == project.language
    assert state["phase"]["title"] == phase_title and state["phase"]["total"] == 10
    assert [(row["id"], row["required"], row["state"]) for row in state["phase"]["items"]] == [
        (item, True, "pending") for item in CURRENT
    ]
    assert [row["title"] for row in state["phase"]["items"][-2:]] == [
        item_title,
        "Acceso a datos y secretos" if project.language == "es" else "Data and secret access",
    ]


def _bucket(name, region, **reads):
    return {
        "bucket": name,
        "region": region,
        "status": "readable",
        "location": {"status": "readable"},
        **reads,
    }


def _save_capture(directory, project, limits):
    auth = authorization(
        identity_user(
            "direct-audit",
            AttachedManagedPolicies=[attachment(DIRECT)],
            **({} if limits == "standalone" else {"PermissionsBoundary": boundary(BOUNDARY)}),
        ),
        identity_user("group-audit", GroupList=["audit-team"]),
        identity_user("network-audit", UserPolicyList=[inline("Network", NETWORK)]),
        identity_user("shared-audit", UserPolicyList=[inline("Broad", BROAD)]),
        identity_user(
            "reader",
            AttachedManagedPolicies=[attachment(UNSAVED)],
            UserPolicyList=[
                inline("Describe", {**NETWORK, "Action": "ec2:DescribeSecurityGroups"})
            ],
        ),
        groups=[{"GroupName": "audit-team", "GroupPolicyList": [inline("Detection", DETECTION)]}],
        roles=[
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
    )
    region = project.regions[0]
    prefix = f"arn:aws:kms:{region}:{project.account_id}:key/"
    refs = {
        "example-logs": prefix + "local",
        "example-absent": None,
        "example-outside": f"arn:aws:kms:{OUTSIDE}:{project.account_id}:key/outside",
        "example-foreign": f"arn:aws:kms:{region}:210987654321:key/foreign",
        "example-missing": prefix + "missing",
        "example-gaps": prefix + "denied",
        "example-malformed": prefix + "malformed",
    }
    trails = [
        {
            "TrailARN": f"arn:aws:cloudtrail:{region}:{project.account_id}:trail/{name}",
            "S3BucketName": name,
            "KmsKeyId": key,
        }
        for name, key in refs.items()
    ]
    buckets = [
        _bucket(
            "example-logs",
            region,
            policy={"status": "readable", "Policy": {"Statement": BUCKET_DECLARATION}},
            versioning={"status": "readable", "Status": "Enabled", "MFADelete": "Enabled"},
            object_lock={"status": "readable", "ObjectLockConfiguration": LOCK},
        ),
        _bucket(
            "example-absent",
            region,
            policy={"status": "verified absence"},
            object_lock={"status": "verified absence"},
        ),
        {**_bucket("example-outside", OUTSIDE), "status": "outside confirmed regions"},
        {
            "bucket": "example-foreign",
            "status": "not readable from the audited account",
            "location": {"status": "not readable from the audited account"},
        },
        _bucket(
            "example-gaps", region, policy={"status": "denied"}, object_lock={"status": "malformed"}
        ),
        _bucket(
            "example-malformed", region, policy={"status": "readable", "Policy": {"Statement": []}}
        ),
    ]
    keys = [
        {
            "KeyId": name,
            "Status": "collected",
            "Policies": [{"PolicyName": "default", "Status": status, **fields}],
        }
        for name, status, fields in (
            ("local", "collected", {"Document": {"Statement": KEY_DECLARATION}}),
            ("denied", "access_denied", {}),
            ("malformed", "parse_error", {}),
        )
    ]
    organization = (
        {"organization_id": None, "management_account_id": None}
        if limits == "standalone"
        else org()
    )
    primary = [
        entry(AUTH, "global", auth),
        entry(ORG, "global", organization),
        entry(TRAILS, region, trails),
        entry(BUCKETS, "global", buckets),
        entry(KEY_POLICIES, region, None, CollectionStatus.access_denied),
    ]
    full = save_full_snapshot(directory, project, primary)
    managed = [{"Arn": DIRECT, "Document": {"Statement": LOG}}]
    if limits == "readable":
        managed.append({"Arn": BOUNDARY, "Document": {"Statement": LIMIT}})
    extra = [entry(MANAGED, "global", managed), entry(KEY_POLICIES, region, keys)]
    if limits == "readable":
        chain = scp_chain()
        chain["chain"][1]["Policies"][0]["Content"] = {"Statement": LIMIT}
        extra.append(entry(SCPS, "global", chain))
    elif limits == "unknown":
        extra.append(entry(SCPS, "global", None, CollectionStatus.access_denied))
    later = NOW + timedelta(days=1)
    extra = [source.model_copy(update={"collected_at": later}) for source in extra]
    complement = save_full_snapshot(
        directory, project, extra, kind="complement", parent=full, started_at=later
    )
    sources = {source.key: (full, source) for source in primary}
    sources.update({source.key: (complement, source) for source in extra})
    return refs, sources


def _token(sources, key):
    snapshot, source = sources[key]
    return f"[[evidence:{snapshot}/{key}@{source.region}]]"


def _read_fact(tool, directory, sources, *, name="phase_facts", item=POINT, label=LABEL):
    selector = {"item_id": item} if name == "phase_facts" else {"fact": FACT}
    total = page = 1
    parts, bodies, inline_starts = [], [], []
    seen_footer, seen_inline = set(), set()
    iam = {_token(sources, key) for key in (AUTH, MANAGED, ORG, SCPS) if key in sources}
    while page <= total:
        output = tool(name, page=page, detail=True, **selector)
        assert len(output) <= 4096
        payload, *footer = evidence_footer(output)
        header, block = payload.split("\n", 1)
        match = re.fullmatch(rf"Page {page} of (\d+)", header)
        assert match, output
        if page == 1:
            total = int(match[1])
            assert total >= (2 if item == POINT else 1), output
        assert int(match[1]) == total
        body = untrusted_payload(block)
        inline_tokens = [match[0] for match in CITATION.finditer(body)]
        assert body.count("[[evidence:") == len(inline_tokens), body
        if body.startswith('"[[evidence:'):
            inline_starts.append(page)
        if name == "phase_facts":
            assert body.startswith(f"Item {item} | Evidence status and facts\n"), output
            chunks = re.split(rf"\nFact {label} \(part \d+\):\n", body)[1:]
        else:
            chunks = [body]
        if chunks and item == POINT:
            assert set(footer) == iam
        seen_footer.update(footer)
        seen_inline.update(inline_tokens)
        parts.extend(chunks)
        bodies.append(body)
        page += 1
    assert seen_footer == iam
    assert seen_inline == (
        {_token(sources, key) for key in (TRAILS, BUCKETS, KEY_POLICIES)}
        if item == POINT
        else set()
    )
    for token in seen_footer | seen_inline:
        match = CITATION.fullmatch(token)
        assert match, token
        origin, key, region = match.groups()
        citation = SnapshotCitation(snapshot=origin, key=key, region=region)
        assert (origin, read_snapshot_entry(directory, citation)) == sources[key], token
    assert "Page out of range" in tool(name, page=page, **selector)
    fact = json.loads("".join(parts))
    fact.pop("name_disclosure", None)  # Only the read_evidence notice, not part of the fact.
    return fact, "\n".join(bodies), inline_starts


def _statement(declaration):
    return {
        "statement": 1,
        "action_scope": {"field": "Action", "values": [declaration["Action"]]},
        "resource_scope": {"field": "Resource", "values": [declaration["Resource"]]},
        **({"condition": declaration["Condition"]} if "Condition" in declaration else {}),
    }


def _assert_identity_observations(fact):
    assert fact["coverage"] == "partial"
    assert fact["observation"] == "security-control change signal observed"
    assert "Role trust is configuration context only" in fact["scope"]
    assert "signals are not linked to observed controls" in fact["scope"]
    rows = {(row["identity"], row["policy"]): row for row in fact["assignments"]}
    families = ("logging", "detection and configuration", "network")
    statements = []
    for identity, policy, owner, route, key, declaration, expected in (
        ("direct-audit", DIRECT, None, "direct", MANAGED, LOG, families[:1]),
        ("group-audit", "Detection", "group/audit-team", "group", AUTH, DETECTION, families[1:2]),
        ("network-audit", "Network", "user/network-audit", "direct", AUTH, NETWORK, families[2:]),
        ("shared-audit", "Broad", "user/shared-audit", "direct", AUTH, BROAD, families),
    ):
        row = rows.pop((identity, policy))
        assert (row["route"], row["assignment_evidence"]) == (route, AUTH)
        if route == "group":
            assert row["via_group"] == "audit-team"
        assert row["document"] == {"status": "readable", "evidence_key": key}
        assert row["effective_scope"] == "unconfirmed"
        assert row["signals"] == {family: [1] for family in expected}
        scope = _statement(declaration)
        actions = scope.pop("action_scope")["values"]
        statements.append(
            {
                "policy": policy,
                **({"owner": owner} if owner else {}),
                "evidence_key": key,
                "statements": [
                    {
                        **scope,
                        "families": list(expected),
                        "matched_actions": actions,
                        "omitted_actions": 0,
                        "assignees": [
                            {
                                "identity_kind": "user",
                                "identity": identity,
                                "route": route,
                                **({"via_group": "audit-team"} if route == "group" else {}),
                            }
                        ],
                    }
                ],
            }
        )
    assert fact["matching_statements"] == statements
    assert set(rows) == {("reader", "Describe"), ("reader", UNSAVED)}
    for policy, observation, status in (
        ("Describe", "not observed in the reviewed evidence", "readable"),
        (UNSAVED, "unknown", "unavailable"),
    ):
        row = rows["reader", policy]
        assert row["assignment_evidence"] == AUTH and not row["signals"]
        assert (row["observation"], row["document"]["status"]) == (observation, status)


def _assert_limits(fact, earlier, limits):
    boundary_row = next(
        row for row in fact["permissions_boundaries"] if row["identity"] == "direct-audit"
    )
    earlier_boundary = next(
        row
        for row in earlier["permissions_boundaries"]["identities"]
        if row["identity"] == "direct-audit"
    )
    assert boundary_row["attachment_evidence"] == AUTH
    assert all(boundary_row[key] == value for key, value in earlier_boundary.items())
    scps = fact["service_control_policies"]
    earlier_scps = earlier["service_control_policies"]
    for field in ("applicability", "coverage", "account_context"):
        assert scps[field] == earlier_scps[field]
    if limits == "readable":
        assert (boundary_row["coverage"], boundary_row["policy_arn"]) == ("readable", BOUNDARY)
        assert boundary_row["document"] == {"status": "readable", "evidence_key": MANAGED}
        (statement,) = boundary_row["statements"]
        assert statement == {**_statement(LIMIT), "effect": "Deny"}
        assert (scps["applicability"], scps["coverage"]) == ("applicable", "complete")
        policy = next(row for row in scps["policies"] if row["policy_id"] == "p-restrict1")
        assert policy["document"] == {"status": "readable", "evidence_key": SCPS}
        assert policy["statements"] == [statement]
        assert set(scps["context_evidence"]) == {ORG, SCPS}
    elif limits == "standalone":
        assert (boundary_row["attachment"], boundary_row["coverage"]) == (
            "not attached",
            "not needed",
        )
        assert (scps["applicability"], scps["coverage"]) == ("not applicable", "not needed")
        assert scps["context_evidence"] == [ORG] and not scps["coverage_evidence"]
        assert "verifies a standalone account" in " ".join(scps["reasons"])
        assert not scps["policies"]
    else:
        assert boundary_row["policy_arn"] == BOUNDARY and boundary_row["coverage"] == "unknown"
        assert boundary_row["document"]["evidence_key"] == MANAGED
        assert boundary_row["document"]["status"] == "unavailable" and not boundary_row.get(
            "statements"
        )
        assert (scps["applicability"], scps["coverage"]) == ("unknown", "unknown")
        assert scps["context_evidence"] == [ORG] and SCPS in scps["coverage_evidence"]
        assert "access_denied" in " ".join(scps["reasons"]) and not scps["policies"]


def _alias_expected(value):
    if isinstance(value, str):
        return value.replace("210987654321", "external-account-a")
    if isinstance(value, list):
        return [_alias_expected(item) for item in value]
    if isinstance(value, dict):
        return {key: _alias_expected(item) for key, item in value.items()}
    return value


def _assert_destination_observations(fact, refs, sources):
    destinations = fact["trail_destinations"]
    trail_source, bucket_source, key_source = (
        _token(sources, key) for key in (TRAILS, BUCKETS, KEY_POLICIES)
    )
    assert [
        (row["trail"], row["bucket"], row["key"], row["source"]) for row in destinations["trails"]
    ] == [
        (saved["TrailARN"], saved["S3BucketName"], _alias_expected(saved["KmsKeyId"]), trail_source)
        for saved in sources[TRAILS][1].data
    ]
    assert destinations["trail_coverage"] == [
        {"region": sources[TRAILS][1].region, "status": "readable", "source": trail_source}
    ]
    assert (
        next(row for row in destinations["trails"] if row["bucket"] == "example-absent")[
            "key_status"
        ]
        == "not configured"
    )
    buckets = {row["bucket"]: row for row in destinations["buckets"]}
    assert set(buckets) == refs.keys()
    assert all(row["source"] == bucket_source for row in buckets.values())
    logs = buckets["example-logs"]
    assert logs["status"] == "readable"
    assert logs["policy_review"] == {
        "status": "readable",
        "source": bucket_source,
        "declarations": [
            {
                "statement": 1,
                "declaration": _alias_expected(BUCKET_DECLARATION),
                "source": bucket_source,
            }
        ],
    }
    assert logs["restrictions"] == {
        name: {"status": "readable", "value": value, "source": bucket_source}
        for name, value in (
            ("versioning", "Enabled"),
            ("mfa_delete", "Enabled"),
            ("object_lock", LOCK),
        )
    }
    for name, policy, lock in (
        ("example-absent", "verified absence", "verified absence"),
        ("example-gaps", "denied", "malformed"),
        ("example-malformed", "malformed", "missing"),
    ):
        assert buckets[name]["policy_review"] == {
            "status": policy,
            "declarations": [],
            "source": bucket_source,
        }
        assert buckets[name]["restrictions"]["object_lock"] == {
            "status": lock,
            "source": bucket_source,
        }
    for name, status in (
        ("example-outside", "outside confirmed regions"),
        ("example-foreign", "not readable from the audited account"),
        ("example-missing", "missing"),
    ):
        row = buckets[name]
        assert row["status"] == status and "policy_review" not in row and "restrictions" not in row

    keys = {row["key"]: row for row in destinations["keys"]}
    assert set(keys) == {_alias_expected(value) for value in refs.values()} - {None}
    local = keys[refs["example-logs"]]
    assert (local["status"], local["source"]) == ("readable", key_source)
    assert local["policy_reviews"] == [
        {
            "policy": "default",
            "status": "readable",
            "source": key_source,
            "declarations": [
                {
                    "statement": 1,
                    "declaration": _alias_expected(KEY_DECLARATION),
                    "source": key_source,
                }
            ],
        }
    ]
    for name, status in (("example-gaps", "denied"), ("example-malformed", "malformed")):
        row = keys[refs[name]]
        assert (row["status"], row["source"]) == (status, key_source)
        assert row["policy_reviews"] == [
            {"policy": "default", "status": status, "source": key_source, "declarations": []}
        ]
    assert keys[refs["example-missing"]]["status"] == "missing"
    assert keys[refs["example-missing"]]["source"] == key_source
    for name, status in (
        ("example-outside", "outside confirmed regions"),
        ("example-foreign", "outside the audited account"),
    ):
        assert keys[_alias_expected(refs[name])] == {
            "key": _alias_expected(refs[name]),
            "status": status,
            "trail_source": trail_source,
        }


@pytest.mark.parametrize("limits", ["readable", "standalone", "unknown"])
def test_integrated_review_keeps_each_saved_observation_separate_and_read_only(review, limits):
    project, directory, tool = review
    refs, sources = _save_capture(directory, project, limits)
    assert PENDING in tool("phase_start", phase_id=PHASE)
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()
    proposals = directory / "mcp" / "proposed_findings.jsonl"
    assert not proposals.exists()

    fact, item_text, _ = _read_fact(tool, directory, sources)
    by_name, evidence_text, inline_starts = _read_fact(
        tool, directory, sources, name="read_evidence"
    )
    assert by_name == fact
    if limits == "readable":
        assert inline_starts, "The fixture must exercise a page beginning at an inline citation"
        privilege_change, _, _ = _read_fact(
            tool, directory, sources, item="5.4", label="privilege_change"
        )
        shared = next(
            row for row in privilege_change["assignments"] if row["identity"] == "shared-audit"
        )
        (wildcard,) = shared["signals"]
        assert wildcard["action_scope"] == _statement(BROAD)["action_scope"]
        assert shared["assignment_evidence"] == shared["document"]["evidence_key"] == AUTH
    earlier, _, _ = _read_fact(tool, directory, sources, item="5.8", label="permissions_limits")
    _assert_identity_observations(fact)
    _assert_limits(fact, earlier, limits)
    _assert_destination_observations(fact, refs, sources)

    assert "Effective scope remains unconfirmed" in fact["scope"]
    assert "access is not evaluated" in fact["trail_destinations"]["scope"]
    assert not re.search(
        r'"(?:steps?|step_sequence|attack_path|control_links?|verdict|severity|findings?)"\s*:'
        r"|\bstep[ _-]+(?:\d+|sequences?)\b"
        r"|\b(?:trail|detector|recorder|rule)\b[^.\n]{0,80}\bcan be\b"
        r"|\b(?:logs?|objects?) (?:cannot|can not|can't) be deleted\b"
        r"|\b(?:logs?|objects?) (?:are|is) (?:protected|immutable)\b"
        r'|\beffective[ _-]+(?:access|scope|permissions)"?\s*(?::|=|is)'
        r'\s*"?(?:allowed|denied|confirmed)\b',
        "\n".join((item_text, evidence_text, json.dumps(fact))),
        re.IGNORECASE,
    )
    assert PENDING in tool("phase_status", phase_id=PHASE)
    assert logbook.read_bytes() == before and not proposals.exists()


def test_eight_item_closure_is_preserved_and_reopening_leaves_59_pending(review):
    project, directory, tool = review
    _, sources = _save_capture(directory, project, "standalone")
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
    closure = "Last closure — declared limitations: 5.6, 5.8"

    status = tool("phase_status", phase_id=PHASE)
    assert "Status: closed" in status and closure in status
    assert "already started or closed" in tool("phase_start", phase_id=PHASE)
    _read_fact(tool, directory, sources)
    assert logbook.read_bytes() == historical

    assert tool("phase_reopen", phase_id=PHASE) == "phase-5 reopened"
    reopened = logbook.read_bytes()
    assert reopened.startswith(historical)
    (line,) = reopened[len(historical) :].splitlines()
    event = json.loads(line)
    assert (event["type"], event["phase_id"]) == ("phase_reopened", PHASE)
    status = tool("phase_status", phase_id=PHASE)
    assert "Status: in_progress" in status and closure in status
    assert "Required progress: 6/10" in status and "Required open: 5.6, 5.8, 5.9, 5.10" in status
    assert PENDING in status
    _read_fact(tool, directory, sources)
    assert logbook.read_bytes() == reopened
