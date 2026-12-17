import json
import re

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from tests.mcp.test_permissions_limits import (
    ACCOUNT,
    AWS,
    ORG,
    SCPS,
    boundary,
    limits_project,
    org,
    scp_chain,
)
from tests.mcp.test_reading import (
    AUTH,
    MANAGED,
    assignment_project,
    call_tool,
    entry,
    evidence_footer,
    identity_role,
    identity_user,
    unalias,
    untrusted_payload,
    without_long_read_notice,
)

FACT = "drystone.facts.iam.privilege_change:privilege_change"
MANAGED_ARN = "arn:aws:iam::aws:policy/ExamplePolicyGovernance"
MISSING_ARN = "arn:aws:iam::aws:policy/NotSaved"
LOCAL_ARN = "arn:aws:iam::123456789012:policy/ExampleLocalGovernance"
SCOPE = "arn:aws:iam::123456789012:policy/review/*"
CONDITION = {"StringEquals": {"aws:PrincipalTag/Team": "policy-review"}}
GRANT = {
    "Sid": "ReviewScope",
    "Effect": "Allow",
    "Action": "IAM:SetDefaultPolicyVersion",
    "Resource": SCOPE,
    "Condition": CONDITION,
}
READ = {"Effect": "Allow", "Action": "iam:GetPolicy", "Resource": SCOPE}


def authorization(*users, groups=(), roles=(), policies=()):
    return {
        "UserDetailList": list(users),
        "GroupDetailList": list(groups),
        "RoleDetailList": list(roles),
        "Policies": list(policies),
    }


def inline(name, *statements):
    return {"PolicyName": name, "PolicyDocument": {"Statement": list(statements)}}


def attachment(arn):
    return {"PolicyArn": arn}


def tokens(sources):
    return {f"[[evidence:{snapshot}/{key}@global]]" for key, snapshot in sources.items()}


def read_point(base, slug, sources, *, status_only=None):
    def page(number):
        raw = call_tool(base, slug, "phase_facts", item_id="5.4", page=number, detail=True)
        assert len(raw) <= 4096
        text = without_long_read_notice(unalias(raw))
        assert "Item 5.4 | Evidence status and facts" in text, text
        return evidence_footer(text)

    first = page(1)
    pages = int(first[0].splitlines()[0].rsplit(" ", 1)[1])
    parts = []
    for number in range(1, pages + 1):
        payload, *footer = first if number == 1 else page(number)
        body = untrusted_payload(payload.split("\n", 1)[1])
        _, *chunks = re.split(r"\nFact privilege_change \(part \d+\):\n", body)
        if chunks:
            parts.extend(chunks)
            assert tokens(sources) <= set(footer) <= tokens({**sources, **(status_only or {})})
    assert parts
    assert "Page out of range" in call_tool(
        base, slug, "phase_facts", item_id="5.4", page=pages + 1
    )
    return json.loads("".join(parts)), pages


def test_saved_declarations_are_cited_by_assignment_and_body_across_pages(tmp_path):
    group = {"GroupName": "review-team", "AttachedManagedPolicies": [attachment(LOCAL_ARN)]}
    policy = {
        "Arn": LOCAL_ARN,
        "DefaultVersionId": "v2",
        "PolicyVersionList": [
            {"VersionId": "v1", "Document": {"Statement": READ}},
            {"VersionId": "v2", "Document": {"Statement": {**GRANT, "Action": "iam:Attach*"}}},
        ],
    }
    auth = authorization(
        identity_user("alice", AttachedManagedPolicies=[attachment(MANAGED_ARN)]),
        *[identity_user(f"reviewer-{n}", GroupList=["review-team"]) for n in range(8)],
        groups=[group],
        roles=[
            identity_role(
                "jobs/AKIAIOSFODNN7EXAMPLE",
                RolePolicyList=[inline("job-policy", {**GRANT, "Action": "*"})],
            )
        ],
        policies=[policy],
    )
    slug, directory, full, complement = assignment_project(
        tmp_path,
        authorization=entry(AUTH, "global", auth),
        managed=entry(MANAGED, "global", [{"Arn": MANAGED_ARN, "Document": {"Statement": GRANT}}]),
    )
    sources = {AUTH: full, MANAGED: complement}
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    fact, pages = read_point(tmp_path, slug, sources)

    assert pages > 1
    assert fact["coverage"] == "complete"
    assert fact["observation"] == "privilege-change risk signal observed"
    assert "effective permissions are not evaluated" in fact["scope"]
    assert "5.8" in fact["scope"]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(fact)
    direct, group_row, *_, role = fact["assignments"]
    assert (direct["identity"], direct["route"], direct["policy"]) == (
        "alice",
        "direct",
        MANAGED_ARN,
    )
    assert direct["assignment_evidence"] == AUTH
    assert direct["document"] == {"status": "readable", "evidence_key": MANAGED}
    (signal,) = direct["signals"]
    assert signal["statement"] == 1 and signal["sid"] == "ReviewScope"
    assert signal["action_scope"] == {"field": "Action", "values": [GRANT["Action"]]}
    assert signal["resource_scope"] == {"field": "Resource", "values": [SCOPE]}
    assert signal["condition"] == CONDITION
    assert (group_row["identity"], group_row["route"], group_row["via_group"]) == (
        "reviewer-0",
        "group",
        "review-team",
    )
    assert group_row["policy"] == LOCAL_ARN and group_row["document"]["evidence_key"] == AUTH
    assert group_row["signals"][0]["action_scope"]["values"] == ["iam:Attach*"]
    assert role["route"] == "role" and role["policy_kind"] == "inline"
    assert role["signals"][0]["action_scope"]["values"] == ["*"]
    for key, snapshot in sources.items():
        check = check_citation(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region="global")
        )
        assert check.exists and check.status is CollectionStatus.collected
    assert logbook.read_bytes() == before
    assert "5.4 | Privilege escalation | required | pending" in call_tool(
        tmp_path, slug, "phase_status"
    )


@pytest.mark.parametrize(
    "problem", ["missing", "access_denied", "malformed", "unverified", "not saved"]
)
def test_managed_attachment_is_not_a_grant_and_does_not_hide_inline_signal(tmp_path, problem):
    auth = authorization(
        identity_user(
            "alice",
            AttachedManagedPolicies=[attachment(MISSING_ARN)],
            UserPolicyList=[inline("ObservedDeclaration", GRANT)],
        )
    )
    managed = None
    if problem == "access_denied":
        managed = entry(MANAGED, "global", None, CollectionStatus.access_denied)
    elif problem != "missing":
        managed = entry(MANAGED, "global", {} if problem == "malformed" else [])
    slug, directory, full, complement = assignment_project(
        tmp_path, authorization=entry(AUTH, "global", auth), managed=managed
    )
    sources = {AUTH: full}
    if problem == "unverified":
        path = directory / "snapshots" / complement / "evidence" / MANAGED / "global.json"
        target = tmp_path / "synthetic-managed.json"
        path.rename(target)
        path.symlink_to(target)
    elif complement:
        sources[MANAGED] = complement

    fact, _ = read_point(tmp_path, slug, sources)

    assert fact["coverage"] == "partial"
    attachment_row, inline_row = fact["assignments"]
    assert attachment_row["assignment_evidence"] == AUTH and attachment_row["policy"] == MISSING_ARN
    assert attachment_row["observation"] == "unknown" and not attachment_row["signals"]
    doc = attachment_row["document"]
    assert doc["status"] == ("malformed" if problem == "malformed" else "unavailable")
    assert {
        "missing": "not collected",
        "access_denied": "access_denied",
        "malformed": "malformed",
        "unverified": "could not be verified",
        "not saved": "not found",
    }[problem] in doc["reason"].lower()
    assert inline_row["signals"][0]["condition"] == CONDITION
    for tool, args in (("phase_facts", {}), ("read_evidence", {"fact": FACT})):
        text, *footer = evidence_footer(call_tool(tmp_path, slug, tool, **args))
        assert "ObservedDeclaration" in text and "privilege-change risk signal observed" in text
        assert set(footer) == tokens(sources)


@pytest.mark.parametrize("problem", [None, "missing", "malformed", "unsupported"])
def test_reviewed_negative_is_not_unknown(tmp_path, problem):
    if problem == "unsupported":
        doc = {"Statement": {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}}
    elif problem == "malformed":
        doc = {"Statement": []}
    else:
        doc = {"Statement": [READ, {**GRANT, "Effect": "Deny"}]}
    auth = authorization(
        identity_user(
            "reader", UserPolicyList=[{"PolicyName": "ReviewPolicy", "PolicyDocument": doc}]
        ),
        roles=[identity_role("trust-only", AssumeRolePolicyDocument={"Statement": GRANT})],
    )
    slug, _, full, _ = assignment_project(
        tmp_path, authorization=None if problem == "missing" else entry(AUTH, "global", auth)
    )

    fact, _ = read_point(tmp_path, slug, {} if problem == "missing" else {AUTH: full})

    if problem is None:
        assert fact["coverage"] == "complete"
        assert fact["observation"] == "not observed in the reviewed evidence"
    else:
        assert fact["coverage"] == "unavailable"
        assert fact["observation"] == "unknown"
    if problem != "missing":
        (row,) = fact["assignments"]
        assert not row["signals"] and row["observation"] == fact["observation"]
        if problem == "unsupported":
            assert any(
                "Unsupported" in gap["reason"] and "NotAction" in gap["reason"]
                for gap in row["statement_gaps"]
            )


def test_unevaluated_limits_and_malformed_statement_do_not_erase_declared_scope(tmp_path):
    malformed = {**GRANT, "Condition": {"StringEquals": {"aws:username": {"invalid": "value"}}}}
    excluded_scope = dict(GRANT)
    excluded_scope["NotResource"] = excluded_scope.pop("Resource")
    auth = authorization(
        identity_user("alice", UserPolicyList=[inline("Scope", malformed, excluded_scope)])
    )
    slug, _, sources = limits_project(
        tmp_path,
        [entry(AUTH, "global", auth), entry(SCPS, "global", None, CollectionStatus.access_denied)],
    )

    fact, _ = read_point(tmp_path, slug, sources)

    assert fact["coverage"] == "partial"
    (row,) = fact["assignments"]
    (gap,) = row["statement_gaps"]
    assert gap["statement"] == 1 and "Malformed Condition" in gap["reason"]
    (signal,) = row["signals"]
    assert signal["statement"] == 2
    assert signal["resource_scope"] == {"field": "NotResource", "values": [SCOPE]}
    assert signal["condition"] == CONDITION
    assert "effective permissions are not evaluated" in fact["scope"]


PROTECTED = SCOPE.replace("*", "protected")
DENY = {
    "Sid": "ProtectedPolicy",
    "Effect": "Deny",
    "Action": GRANT["Action"],
    "Resource": PROTECTED,
    "Condition": {"StringEquals": {"aws:PrincipalTag/Team": "policy-review"}},
}
EXPECTED_GRANT = {
    "statement": 1,
    "sid": GRANT["Sid"],
    "action_scope": {"field": "Action", "values": [GRANT["Action"]]},
    "resource_scope": {"field": "Resource", "values": [SCOPE]},
    "condition": CONDITION,
}
EXPECTED_DENY = {
    **EXPECTED_GRANT,
    "sid": DENY["Sid"],
    "effect": "Deny",
    "resource_scope": {"field": "Resource", "values": [PROTECTED]},
    "condition": DENY["Condition"],
}


def governance_chain(**fields):
    chain = scp_chain(**fields)
    chain["chain"][1]["Policies"][0]["Content"] = {"Statement": DENY}
    return chain


def boundary_entry(*statements):
    return entry(MANAGED, "global", [{"Arn": AWS, "Document": {"Statement": list(statements)}}])


def assert_grant_unconfirmed(fact):
    (assignment,) = fact["assignments"]
    assert assignment["observation"] == "privilege-change risk signal observed"
    assert assignment["assignment_evidence"] == AUTH
    assert assignment["document"] == {"status": "readable", "evidence_key": AUTH}
    assert assignment["signals"] == [EXPECTED_GRANT]
    assert assignment["effective_scope"] == "unconfirmed"
    return assignment


def read_saved_fact(base, slug, sources):
    parts, page, total = [], 1, 1
    while page <= total:
        raw = call_tool(base, slug, "read_evidence", fact=FACT, page=page, detail=True)
        assert len(raw) <= 4096
        text = without_long_read_notice(unalias(raw))
        payload, *footer = evidence_footer(text)
        header, block = payload.split("\n", 1)
        total = int(header.rsplit(" ", 1)[1])
        assert set(footer) == tokens(sources)
        parts.append(untrusted_payload(block))
        page += 1
    fact = json.loads("".join(parts))
    fact.pop("name_disclosure", None)
    return fact


def test_scoped_restrictions_are_independently_cited_alongside_group_grant(tmp_path):
    auth = authorization(
        identity_user("alice", GroupList=["reviewers"], PermissionsBoundary=boundary(AWS)),
        groups=[{"GroupName": "reviewers", "GroupPolicyList": [inline("Governance", GRANT)]}],
        roles=[identity_role("trust-only", AssumeRolePolicyDocument={"Statement": GRANT})],
    )
    slug, directory, sources = limits_project(
        tmp_path,
        [entry(AUTH, "global", auth), entry(ORG, "global", org())],
        [boundary_entry(DENY, GRANT), entry(SCPS, "global", governance_chain())],
    )
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()

    fact, pages = read_point(tmp_path, slug, sources)

    assert pages > 1
    first_page = call_tool(tmp_path, slug, "phase_facts", item_id="5.4", page=1)
    assert f"{ORG} | global | collected" in first_page
    assert f"{SCPS} | global | collected" in first_page
    assert fact == read_saved_fact(tmp_path, slug, sources)
    assignment = assert_grant_unconfirmed(fact)
    assert (assignment["route"], assignment["via_group"]) == ("group", "reviewers")
    (limit,) = fact["permissions_boundaries"]
    assert (limit["identity_kind"], limit["identity"]) == ("user", "alice")
    assert limit["attachment"] == "attached" and limit["policy_arn"] == AWS
    assert limit["attachment_evidence"] == AUTH
    assert limit["document"] == {"status": "readable", "evidence_key": MANAGED}
    assert limit["coverage"] == "readable"
    assert limit["statements"] == [
        EXPECTED_DENY,
        {**EXPECTED_GRANT, "statement": 2, "effect": "Allow"},
    ]
    scps = fact["service_control_policies"]
    assert (scps["account_context"], scps["applicability"], scps["coverage"]) == (
        "member",
        "applicable",
        "complete",
    )
    assert set(scps["context_evidence"]) == {ORG, SCPS}
    _, scoped, _ = scps["policies"]
    assert (scoped["target_type"], scoped["target_id"], scoped["policy_id"]) == (
        "ORGANIZATIONAL_UNIT",
        "ou-abcd-abcdefgh",
        "p-restrict1",
    )
    assert scoped["document"]["evidence_key"] == SCPS
    assert scoped["statements"] == [EXPECTED_DENY]
    assert "not evaluated" in fact["scope"] and "Role trust" in fact["scope"]
    for key, snapshot in sources.items():
        check = check_citation(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region="global")
        )
        assert check.exists and check.status is CollectionStatus.collected
    assert logbook.read_bytes() == before


def make_uncitable(tmp_path, directory, sources, key):
    path = directory / "snapshots" / sources.pop(key) / "evidence" / key / "global.json"
    target = tmp_path / "synthetic-source.json"
    path.rename(target)
    path.symlink_to(target)


@pytest.mark.parametrize(
    ("problem", "reason"),
    [
        ("missing", "not collected"),
        ("denied", "access_denied"),
        ("malformed", "malformed"),
        ("unverified", "could not be verified"),
    ],
)
def test_unreadable_scps_leave_same_grant_and_independent_boundary(tmp_path, problem, reason):
    auth = authorization(
        identity_user(
            "alice", UserPolicyList=[inline("Governance", GRANT)], PermissionsBoundary=boundary(AWS)
        )
    )
    entries = [entry(AUTH, "global", auth), entry(ORG, "global", org()), boundary_entry(DENY)]
    if problem == "denied":
        entries.append(entry(SCPS, "global", None, CollectionStatus.access_denied))
    elif problem != "missing":
        entries.append(entry(SCPS, "global", [] if problem == "malformed" else governance_chain()))
    slug, directory, sources = limits_project(tmp_path, entries)
    if problem == "unverified":
        make_uncitable(tmp_path, directory, sources, SCPS)

    fact, _ = read_point(tmp_path, slug, sources)

    assert fact == read_saved_fact(tmp_path, slug, sources)
    assert_grant_unconfirmed(fact)
    (limit,) = fact["permissions_boundaries"]
    assert limit["statements"] == [EXPECTED_DENY]
    scps = fact["service_control_policies"]
    assert scps["coverage"] == "unknown" and scps["applicability"] == "unknown"
    assert scps["context_evidence"] == [ORG]
    assert not scps["policies"] and reason in " ".join(scps["reasons"]).lower()
    assert (SCPS in scps["coverage_evidence"]) is (problem in {"denied", "malformed"})
    if problem == "denied":
        check = check_citation(
            directory, SnapshotCitation(snapshot=sources[SCPS], key=SCPS, region="global")
        )
        assert check.exists and check.status is CollectionStatus.access_denied


@pytest.mark.parametrize(
    ("context", "chain", "expected", "source"),
    [
        ({"organization_id": None, "management_account_id": None}, None, "standalone", ORG),
        (org(ACCOUNT), None, "management", ORG),
        (
            None,
            {"account_id": ACCOUNT, "management_account_id": None, "chain": []},
            "standalone",
            SCPS,
        ),
        (org(None), governance_chain(management_account_id=ACCOUNT), "management", SCPS),
    ],
)
def test_verified_non_applicability_is_not_unreadable(tmp_path, context, chain, expected, source):
    auth = authorization(identity_user("alice", UserPolicyList=[inline("Governance", GRANT)]))
    entries = [entry(AUTH, "global", auth)]
    if context is not None:
        entries.append(entry(ORG, "global", context))
    status = CollectionStatus.collected if chain is not None else CollectionStatus.access_denied
    entries.append(entry(SCPS, "global", chain, status))
    slug, _, sources = limits_project(tmp_path, entries)
    # The item lists all collection statuses, but not all establish non-applicability.
    status_only = {key: sources.pop(key) for key in (ORG, SCPS) if key in sources and key != source}

    fact, _ = read_point(tmp_path, slug, sources, status_only=status_only)

    assert fact == read_saved_fact(tmp_path, slug, sources)
    assert_grant_unconfirmed(fact)
    (limit,) = fact["permissions_boundaries"]
    assert limit["attachment"] == "not attached"
    assert limit["coverage"] == "not needed" and limit["attachment_evidence"] == AUTH
    scps = fact["service_control_policies"]
    assert (scps["account_context"], scps["applicability"], scps["coverage"]) == (
        expected,
        "not applicable",
        "not needed",
    )
    assert scps["context_evidence"] == [source]
    assert "access_denied" not in " ".join(scps["reasons"])


@pytest.mark.parametrize(
    "problem", ["attachment", "type", "missing", "malformed", "denied", "unverified"]
)
def test_boundary_gap_does_not_hide_grant_or_saved_scp(tmp_path, problem):
    attachment_fields = boundary(AWS)
    managed = boundary_entry(DENY)
    if problem == "attachment":
        attachment_fields, managed = {}, None
    elif problem == "type":
        attachment_fields["PermissionsBoundaryType"] = "Unsupported"
        managed = None
    elif problem == "missing":
        managed = None
    elif problem == "malformed":
        managed = boundary_entry()
    elif problem == "denied":
        managed = entry(MANAGED, "global", None, CollectionStatus.access_denied)
    auth = authorization(
        identity_user(
            "alice",
            UserPolicyList=[inline("Governance", GRANT)],
            PermissionsBoundary=attachment_fields,
        )
    )
    slug, directory, sources = limits_project(
        tmp_path,
        [entry(AUTH, "global", auth), entry(SCPS, "global", governance_chain())],
        [managed] if managed is not None else [],
    )
    if problem == "unverified":
        make_uncitable(tmp_path, directory, sources, MANAGED)

    fact, _ = read_point(tmp_path, slug, sources)

    assert_grant_unconfirmed(fact)
    (limit,) = fact["permissions_boundaries"]
    assert limit["coverage"] == "unknown" and not limit.get("statements")
    assert limit["attachment_evidence"] == AUTH
    assert {
        "attachment": "malformed",
        "type": "unsupported",
        "missing": "not collected",
        "malformed": "statement",
        "denied": "access_denied",
        "unverified": "could not be verified",
    }[problem] in json.dumps(limit).lower()
    assert fact["service_control_policies"]["policies"][1]["statements"] == [EXPECTED_DENY]


def test_incomplete_scp_coverage_preserves_readable_declarations(tmp_path):
    auth = authorization(identity_user("alice", UserPolicyList=[inline("Governance", GRANT)]))
    chain = governance_chain()
    chain["chain"][0]["Policies"][0]["Content"] = {"Statement": {**DENY, "Condition": {}}}
    chain["chain"][-1]["Policies"][0].pop("Content")
    slug, _, sources = limits_project(
        tmp_path, [entry(AUTH, "global", auth), entry(SCPS, "global", chain)]
    )

    fact, _ = read_point(tmp_path, slug, sources)

    assert_grant_unconfirmed(fact)
    scps = fact["service_control_policies"]
    assert scps["coverage"] == "partial"
    unsupported, scoped, unavailable = scps["policies"]
    assert not unsupported["statements"]
    assert (
        unsupported["statement_gaps"][0]["reason"]
        == "Malformed Condition; expected operators with context keys and values."
    )
    assert scoped["statements"] == [EXPECTED_DENY]
    assert unavailable["document"]["status"] == "unavailable"
