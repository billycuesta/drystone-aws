"""Exercise the saved identity-policy review through the in-memory MCP client."""

import json
import re
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import append
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.mcp.test_permissions_limits import AWS, ORG, SCPS, boundary, limits_project, org
from tests.mcp.test_privilege_change import (
    attachment,
    authorization,
    boundary_entry,
    governance_chain,
    inline,
    make_uncitable,
    read_point,
    tokens,
)
from tests.mcp.test_reading import (
    AUTH,
    MANAGED,
    NOW,
    assignment_project,
    call_tool,
    entry,
    evidence_footer,
    identity_role,
    identity_user,
    make_project,
    save_full_snapshot,
    unalias,
    untrusted_payload,
    without_long_read_notice,
)

POINT = "5.9"
FACT = "drystone.facts.iam.security_control_permissions:security_control_permissions"
PENDING = "5.9 | Security control permissions | required | pending | -"
HISTORICAL = tuple(f"5.{n}" for n in range(1, 9))
CURRENT = (*HISTORICAL, POINT, "5.10")
REVIEW_POLICY = "arn:aws:iam::aws:policy/ExampleControlReview"
LOGGING = "logging"
DETECTION = "detection and configuration"
NETWORK = "network"
CONDITION = {"StringEquals": {"aws:PrincipalTag/Team": "control-review"}}
LOG_GRANT = {
    "Sid": "ReviewLogging",
    "Effect": "Allow",
    "Action": ["LOGS:PutRetentionPolic?", "logs:DescribeLogGroups"],
    "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:example:*",
    "Condition": CONDITION,
}
DETECTION_GRANT = {
    "Effect": "Allow",
    "Action": ["guardduty:UpdateDetector", "cloudwatch:DeleteAlarms"],
    "Resource": "*",
}
NETWORK_GRANT = {
    "Effect": "Allow",
    "Action": "ec2:ModifySecurityGroupRules",
    "NotResource": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-example",
}
READ = {"Effect": "Allow", "Action": "ec2:DescribeSecurityGroups", "Resource": "*"}
TRAILS = "cloudtrail/trail_log_groups"
BUCKETS = "s3/trail_destinations"
KEY_POLICIES = "kms/key_policies"


def read_review(base, slug, sources, *, tool="phase_facts"):
    args = {"item_id": POINT} if tool == "phase_facts" else {"fact": FACT}
    expected = tokens(sources)
    parts, page, total = [], 1, 1
    while page <= total:
        raw = call_tool(base, slug, tool, page=page, detail=True, **args)
        assert len(raw) <= 4096
        payload, *footer = evidence_footer(without_long_read_notice(unalias(raw)))
        header, block = payload.split("\n", 1)
        total = int(header.rsplit(" ", 1)[1])
        body = untrusted_payload(block)
        assert body.count("[[evidence:") == len(re.findall(r"\[\[evidence:[^\]]+\]\]", body))
        if tool == "phase_facts":
            assert body.startswith("Item 5.9 | Evidence status and facts"), raw
            _, *chunks = re.split(r"\nFact security_control_permissions \(part \d+\):\n", body)
            if chunks:
                assert set(footer) == expected
                parts.extend(chunks)
        else:
            assert set(footer) == expected
            parts.append(body)
        page += 1
    assert parts
    assert "Page out of range" in call_tool(base, slug, tool, page=page, **args)
    fact = json.loads("".join(parts))
    fact.pop("name_disclosure", None)
    return fact, total


def assert_signal(fact, row, families, declaration, matched, *, omitted=0, statement=1):
    assert row["effective_scope"] == "unconfirmed"
    assert row["signals"] == {family: [statement] for family in families}
    (policy,) = [p for p in fact["matching_statements"] if p["policy"] == row["policy"]]
    (signal,) = policy["statements"]
    selector = "Resource" if "Resource" in declaration else "NotResource"
    assert {key: value for key, value in signal.items() if key != "assignees"} == {
        "statement": statement,
        "families": families,
        "matched_actions": matched,
        "omitted_actions": omitted,
        "resource_scope": {"field": selector, "values": [declaration[selector]]},
        **({"condition": declaration["Condition"]} if "Condition" in declaration else {}),
        **({"sid": declaration["Sid"]} if "Sid" in declaration else {}),
    }


def test_saved_declarations_are_grouped_and_cited_without_linking_controls(tmp_path):
    global_grant = {**READ, "Action": "*"}
    auth = authorization(
        identity_user("direct-reviewer", AttachedManagedPolicies=[attachment(REVIEW_POLICY)]),
        *[identity_user(f"reviewer-{n}", GroupList=["reviewers"]) for n in range(5)],
        groups=[
            {"GroupName": "reviewers", "GroupPolicyList": [inline("Detection", DETECTION_GRANT)]}
        ],
        roles=[
            identity_role("network-review", RolePolicyList=[inline("Network", NETWORK_GRANT)]),
            identity_role("shared-review", RolePolicyList=[inline("Shared", global_grant)]),
            identity_role("trust-only", AssumeRolePolicyDocument={"Statement": NETWORK_GRANT}),
        ],
    )
    slug, directory, full, complement = assignment_project(
        tmp_path,
        authorization=entry(AUTH, "global", auth),
        managed=entry(
            MANAGED, "global", [{"Arn": REVIEW_POLICY, "Document": {"Statement": LOG_GRANT}}]
        ),
    )
    sources = {AUTH: full, MANAGED: complement}
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    fact, pages = read_review(tmp_path, slug, sources)

    assert pages > 1
    assert fact == read_review(tmp_path, slug, sources, tool="read_evidence")[0]
    assert fact["coverage"] == "complete"
    assert fact["observation"] == "security-control change signal observed"
    assert "Role trust is configuration context only" in fact["scope"]
    assert "Effective scope remains unconfirmed" in fact["scope"]
    assert not {"steps", "paths", "severity", "verdict", "findings"} & fact.keys()
    rows = {row["identity"]: row for row in fact["assignments"]}
    assert "trust-only" not in rows
    assert all(row["assignment_evidence"] == AUTH for row in rows.values())
    direct = rows["direct-reviewer"]
    assert (direct["route"], direct["policy"]) == ("direct", REVIEW_POLICY)
    assert direct["document"] == {"status": "readable", "evidence_key": MANAGED}
    assert set(direct["signals"]) == {LOGGING}
    assert_signal(fact, direct, [LOGGING], LOG_GRANT, ["LOGS:PutRetentionPolic?"], omitted=1)
    group = rows["reviewer-0"]
    assert (group["route"], group["via_group"], group["policy"]) == (
        "group",
        "reviewers",
        "Detection",
    )
    assert group["document"] == {"status": "readable", "evidence_key": AUTH}
    assert set(group["signals"]) == {DETECTION}
    assert_signal(fact, group, [DETECTION], DETECTION_GRANT, DETECTION_GRANT["Action"])
    role = rows["network-review"]
    assert (role["route"], role["policy"]) == ("role", "Network")
    assert set(role["signals"]) == {NETWORK}
    assert_signal(fact, role, [NETWORK], NETWORK_GRANT, [NETWORK_GRANT["Action"]])
    assert set(rows["shared-review"]["signals"]) == {LOGGING, DETECTION, NETWORK}
    assert_signal(fact, rows["shared-review"], [LOGGING, DETECTION, NETWORK], global_grant, ["*"])
    earlier, _ = read_point(tmp_path, slug, sources)
    earlier_row = next(row for row in earlier["assignments"] if row["identity"] == "shared-review")
    assert earlier_row["signals"][0]["action_scope"] == {"field": "Action", "values": ["*"]}
    for key, snapshot in sources.items():
        check = check_citation(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region="global")
        )
        assert check.exists and check.status is CollectionStatus.collected
    assert PENDING in call_tool(tmp_path, slug, "phase_status")
    assert logbook.read_bytes() == before


@pytest.mark.parametrize(
    "problem", [None, "missing", "denied", "malformed", "unverified", "unsupported"]
)
def test_unknown_policy_coverage_is_distinct_from_readable_negative(tmp_path, problem):
    fields, managed = {}, None
    if problem is None:
        fields["UserPolicyList"] = [inline("ReadOnly", READ, {**LOG_GRANT, "Effect": "Deny"})]
    elif problem == "unsupported":
        fields["UserPolicyList"] = [
            inline("Exclusions", {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"})
        ]
    else:
        fields["AttachedManagedPolicies"] = [attachment(REVIEW_POLICY)]
        if problem == "denied":
            managed = entry(MANAGED, "global", None, CollectionStatus.access_denied)
        elif problem == "malformed":
            managed = entry(
                MANAGED, "global", [{"Arn": REVIEW_POLICY, "Document": {"Statement": []}}]
            )
        elif problem == "unverified":
            managed = entry(
                MANAGED, "global", [{"Arn": REVIEW_POLICY, "Document": {"Statement": LOG_GRANT}}]
            )
    auth = authorization(identity_user("reviewer", **fields))
    slug, directory, full, complement = assignment_project(
        tmp_path, authorization=entry(AUTH, "global", auth), managed=managed
    )
    sources = {AUTH: full, **({MANAGED: complement} if complement else {})}
    if problem == "unverified":
        make_uncitable(tmp_path, directory, sources, MANAGED)

    fact, _ = read_review(tmp_path, slug, sources)

    (row,) = fact["assignments"]
    assert not row["signals"] and "effective_scope" not in row
    assert row["observation"] == fact["observation"]
    if problem is None:
        assert fact["coverage"] == "complete"
        assert fact["observation"] == "not observed in the reviewed evidence"
        assert not row["statement_gaps"]
    else:
        assert fact["coverage"] == "unavailable" and fact["observation"] == "unknown"
        if problem == "unsupported":
            assert row["document"]["status"] == "readable"
            (gap,) = row["statement_gaps"]
            assert gap["statement"] == 1 and "Unsupported Allow with NotAction" in gap["reason"]
        else:
            assert row["policy"] == REVIEW_POLICY and row["assignment_evidence"] == AUTH
            status = "malformed" if problem == "malformed" else "unavailable"
            assert row["document"]["status"] == status
            assert {
                "missing": "not collected",
                "denied": "access_denied",
                "malformed": "statement",
                "unverified": "could not be verified",
            }[problem] in row["document"]["reason"].lower()


@pytest.mark.parametrize(
    "limits", ["readable", "not applicable", "missing", "denied", "malformed", "unverified"]
)
def test_limits_are_independent_and_do_not_erase_a_saved_grant(tmp_path, limits):
    malformed_statement = {
        **LOG_GRANT,
        "Condition": {"StringEquals": {"aws:username": {"bad": "value"}}},
    }
    auth = authorization(
        identity_user(
            "reviewer",
            UserPolicyList=[inline("Logging", malformed_statement, LOG_GRANT)],
            **({} if limits == "not applicable" else {"PermissionsBoundary": boundary(AWS)}),
        )
    )
    deny = {**LOG_GRANT, "Effect": "Deny"}
    chain = governance_chain()
    chain["chain"][1]["Policies"][0]["Content"] = {"Statement": deny}
    sources_to_save = [entry(AUTH, "global", auth)]
    if limits == "not applicable":
        sources_to_save.append(
            entry(ORG, "global", {"organization_id": None, "management_account_id": None})
        )
    else:
        sources_to_save.append(entry(ORG, "global", org()))
    complement = []
    if limits in ("readable", "unverified"):
        complement = [boundary_entry(deny), entry(SCPS, "global", chain)]
    elif limits == "denied":
        complement = [
            entry(key, "global", None, CollectionStatus.access_denied) for key in (MANAGED, SCPS)
        ]
    elif limits == "malformed":
        complement = [boundary_entry(), entry(SCPS, "global", [])]
    slug, directory, sources = limits_project(tmp_path, sources_to_save, complement)
    if limits == "unverified":
        make_uncitable(tmp_path, directory, sources, SCPS)

    fact, _ = read_review(tmp_path, slug, sources)

    assert fact == read_review(tmp_path, slug, sources, tool="read_evidence")[0]
    assert fact["coverage"] == "partial"
    (row,) = fact["assignments"]
    (gap,) = row["statement_gaps"]
    assert gap["statement"] == 1 and "Malformed Condition" in gap["reason"]
    assert_signal(
        fact, row, [LOGGING], LOG_GRANT, ["LOGS:PutRetentionPolic?"], omitted=1, statement=2
    )
    (limit,) = fact["permissions_boundaries"]
    scps = fact["service_control_policies"]
    assert limit["attachment_evidence"] == AUTH
    assert set(scps["context_evidence"]) == ({ORG, SCPS} if limits == "readable" else {ORG})
    if limits in ("readable", "unverified"):
        assert limit["coverage"] == "readable" and limit["document"]["evidence_key"] == MANAGED
        (statement,) = limit["statements"]
        assert statement["effect"] == "Deny" and statement["condition"] == CONDITION
    elif limits == "not applicable":
        assert (limit["attachment"], limit["coverage"]) == ("not attached", "not needed")
    else:
        assert limit["coverage"] == "unknown" and not limit.get("statements")
        if limits in ("denied", "malformed"):
            assert limit["document"]["evidence_key"] == MANAGED
            assert SCPS in scps["coverage_evidence"]
    if limits == "readable":
        assert scps["applicability"] == "applicable" and scps["coverage"] == "complete"
        policy = scps["policies"][1]
        assert policy["document"]["evidence_key"] == SCPS
        assert policy["statements"] == [statement]
    elif limits == "not applicable":
        assert scps["applicability"] == "not applicable" and scps["coverage"] == "not needed"
    else:
        assert scps["coverage"] == "unknown" and not scps["policies"]


@pytest.mark.parametrize("language", ["en", "es"])
def test_required_point_uses_the_existing_full_snapshot_gate_and_localized_display(
    tmp_path, language
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, (), kind="inventory", started_at=NOW - timedelta(days=1))
    assert "phase 5 requires a readable full snapshot" in call_tool(
        tmp_path, project.slug, "phase_start", phase_id="phase-5"
    )
    save_full_snapshot(directory, project, ())
    started = call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    assert "Required progress: 0/10" in started and PENDING in started
    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["phase"]["total"] == 10
    assert tuple(row["id"] for row in state["phase"]["items"]) == CURRENT
    assert state["phase"]["items"][-2:] == [
        {
            "id": POINT,
            "required": True,
            "state": "pending",
            "title": "Permisos sobre controles de seguridad"
            if language == "es"
            else "Security control permissions",
        },
        {
            "id": "5.10",
            "required": True,
            "state": "pending",
            "title": "Acceso a datos y secretos" if language == "es" else "Data and secret access",
        },
    ]
    fact, _ = read_review(tmp_path, project.slug, {})
    assert fact["observation"] == "unknown" and fact["coverage"] == "unavailable"


def test_trail_destinations_report_independent_cited_coverage_without_declarations(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    region = project.regions[0]
    other = "ap-south-2"
    prefix = f"arn:aws:kms:{region}:{project.account_id}:key/"
    local, missing, denied, malformed = (
        prefix + name for name in ("local", "missing", "denied", "malformed")
    )
    external = f"arn:aws:kms:{region}:210987654321:key/external"
    outside = f"arn:aws:kms:{other}:{project.account_id}:key/outside"
    records = [
        ("protected", local),
        ("outside", outside),
        ("unknown", external),
        ("partial", denied),
        ("missing", missing),
        ("no-key", None),
        ("malformed", malformed),
    ]
    trails = [
        {
            "TrailARN": f"arn:aws:cloudtrail:{region}:{project.account_id}:trail/{bucket}",
            "S3BucketName": bucket,
            "KmsKeyId": key,
        }
        for bucket, key in records
    ]
    marker = "DO_NOT_RENDER_POLICY_OR_RESTRICTION_DETAILS"
    policy = {"Statement": {"Sid": marker}}
    protected = {
        "bucket": "protected",
        "region": region,
        "status": "readable",
        "location": {"status": "readable"},
        "policy": {"status": "readable", "Policy": policy},
        "versioning": {"status": "readable", "Status": "Enabled", "MFADelete": "Enabled"},
        "object_lock": {"status": "verified absence"},
    }
    buckets = [
        protected,
        {
            **protected,
            "bucket": "partial",
            "policy": {"status": "verified absence"},
            "versioning": {"status": "denied"},
            "object_lock": {"status": "malformed"},
        },
        {
            "bucket": "outside",
            "region": other,
            "status": "outside confirmed regions",
            "location": {"status": "readable"},
        },
        {
            "bucket": "unknown",
            "status": "not readable from the audited account",
            "location": {"status": "not readable from the audited account"},
        },
        {**protected, "bucket": "malformed", "policy": [marker]},
        {**protected, "bucket": "not-a-trail-destination"},
    ]
    full = save_full_snapshot(
        directory,
        project,
        (
            entry(TRAILS, region, trails),
            entry(BUCKETS, "global", buckets),
            entry(KEY_POLICIES, region, None, CollectionStatus.access_denied),
        ),
    )
    keys = [
        {
            "KeyId": "local",
            "Status": "collected",
            "Policies": [{"PolicyName": "default", "Status": "collected", "Document": policy}],
        },
        {
            "KeyId": "denied",
            "Status": "collected",
            "Policies": [{"PolicyName": "default", "Status": "access_denied"}],
        },
        {
            "KeyId": "malformed",
            "Status": "collected",
            "Policies": [{"PolicyName": "default", "Status": "parse_error", "Raw": marker}],
        },
    ]
    retry_time = NOW + timedelta(days=1)
    retry = save_full_snapshot(
        directory,
        project,
        (
            entry(KEY_POLICIES, region, keys).model_copy(update={"collected_at": retry_time}),
            # A complement cannot extend the confirmed scope even if another region was saved.
            entry(
                TRAILS, other, [{**trails[0], "S3BucketName": "not-a-trail-destination"}]
            ).model_copy(update={"collected_at": retry_time}),
        ),
        kind="complement",
        parent=full,
        started_at=retry_time,
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    before = (directory / "logbook.jsonl").read_bytes()
    fact, pages = read_review(tmp_path, project.slug, {})
    assert pages > 1
    assert fact == read_review(tmp_path, project.slug, {}, tool="read_evidence")[0]
    summary = call_tool(tmp_path, project.slug, "phase_facts")
    assert "Read phase_facts for item 5.9 for cited trail destination coverage." in summary
    assert marker not in summary and "key/local" not in summary
    review = fact["trail_destinations"]
    assert marker not in json.dumps(review) and "MFADelete" not in json.dumps(review)
    assert "not-a-trail-destination" not in json.dumps(review)

    def cite(snapshot, key, where):
        assert check_citation(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region=where)
        ).exists
        return f"[[evidence:{snapshot}/{key}@{where}]]"

    trail_source = cite(full, TRAILS, region)
    assert {row["source"] for row in review["trails"]} == {trail_source}
    assert {(row["bucket"], row["key"]) for row in review["trails"]} == {
        (bucket, key.replace("210987654321", "external-account-a") if key else key)
        for bucket, key in records
    }
    assert (
        next(row for row in review["trails"] if row["bucket"] == "no-key")["key_status"]
        == "not configured"
    )
    by_bucket = {row["bucket"]: row for row in review["buckets"]}
    bucket_source = cite(full, BUCKETS, "global")
    assert {row["source"] for row in by_bucket.values()} == {bucket_source}
    assert by_bucket["protected"]["reads"] == {
        "location": "readable",
        "policy": "readable",
        "versioning": "readable",
        "object_lock": "verified absence",
    }
    assert by_bucket["partial"]["reads"] == {
        "location": "readable",
        "policy": "verified absence",
        "versioning": "denied",
        "object_lock": "malformed",
    }
    assert by_bucket["malformed"]["reads"]["policy"] == "malformed"
    assert by_bucket["missing"]["status"] == "missing"
    assert by_bucket["outside"]["status"] == "outside confirmed regions"
    assert by_bucket["outside"]["reads"] == {"location": "readable"}
    assert by_bucket["unknown"]["status"] == "not readable from the audited account"
    by_key = {row["key"]: row for row in review["keys"]}
    key_source = cite(retry, KEY_POLICIES, region)
    for key, status in (
        (local, "readable"),
        (denied, "denied"),
        (missing, "missing"),
        (malformed, "malformed"),
    ):
        assert (by_key[key]["status"], by_key[key]["source"]) == (status, key_source)
    assert by_key[external.replace("210987654321", "external-account-a")]["status"] == (
        "outside the audited account"
    )
    assert by_key[outside]["status"] == "outside confirmed regions"
    assert (directory / "logbook.jsonl").read_bytes() == before


def test_legacy_or_unavailable_trail_sources_do_not_claim_absence(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    region = project.regions[0]
    legacy = {"TrailARN": f"arn:aws:cloudtrail:{region}:{project.account_id}:trail/legacy"}
    save_full_snapshot(
        directory,
        project,
        (
            entry(
                TRAILS,
                region,
                [legacy, {"TrailARN": legacy["TrailARN"] + "-bad", "S3BucketName": []}],
            ),
            entry(TRAILS, "eu-west-2", None, CollectionStatus.access_denied),
        ),
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    review = read_review(tmp_path, project.slug, {})[0]["trail_destinations"]
    assert {(row["bucket_status"], row["key_status"]) for row in review["trails"]} == {
        ("missing", "missing"),
        ("malformed", "missing"),
    }
    assert "denied" in {row["status"] for row in review["trail_coverage"]}
    assert not review["buckets"] and not review["keys"]


def test_prior_eight_item_closure_is_retained_and_reopening_leaves_59_pending(tmp_path):
    auth = authorization(identity_user("reviewer", UserPolicyList=[inline("Logging", LOG_GRANT)]))
    slug, directory, full, _ = assignment_project(
        tmp_path, authorization=entry(AUTH, "global", auth)
    )
    phase = "phase-5"
    for item in HISTORICAL[:-1]:
        record_resolution(
            directory,
            phase,
            item,
            "reviewed",
            basis="auditor_declaration",
            conclusion="Historical review",
        )
    append(directory, {"type": "phase_closed", "phase_id": phase, "declared_limitations": ["5.8"]})
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()
    closed = call_tool(tmp_path, slug, "phase_status")
    assert "Status: closed" in closed and "Last closure — declared limitations: 5.8" in closed
    read_review(tmp_path, slug, {AUTH: full})
    assert logbook.read_bytes() == before

    assert call_tool(tmp_path, slug, "phase_reopen", phase_id=phase) == "phase-5 reopened"
    reopened = logbook.read_bytes()
    assert reopened.startswith(before)
    (event,) = reopened[len(before) :].splitlines()
    assert json.loads(event)["type"] == "phase_reopened"
    status = call_tool(tmp_path, slug, "phase_status")
    assert "Required progress: 7/10" in status and "Required open: 5.8, 5.9, 5.10" in status
    assert "Last closure — declared limitations: 5.8" in status and PENDING in status
    read_review(tmp_path, slug, {AUTH: full})
    assert logbook.read_bytes() == reopened
