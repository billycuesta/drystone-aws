import json
import re
from datetime import timedelta
from urllib.parse import quote

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import read_logbook
from drystone.phases.progress import record_resolution
from drystone.project.store import create_project
from tests.facts.test_tables import NOW, entry
from tests.mcp.test_reading import (
    call_tool,
    evidence_footer,
    save_full_snapshot,
    untrusted_payload,
)
from tests.project.test_project_store import make_project

AUTH = "iam/authorization_details"
MANAGED = "iam/managed_policy_documents"
FACT = "drystone.facts.iam.broad_permissions_fact:broad_permissions"
AWS_POLICY = "arn:aws:iam::aws:policy/ExampleReports"
LOCAL_POLICY = "arn:aws:iam::123456789012:policy/ScopedReports"
REPORT = "arn:aws:s3:::synthetic-reports/monthly.csv"


def _allow(action, resource, **fields):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **fields}


def _gaad(inline=(), *, policies=(), attachments=()):
    return {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [
            {
                "RoleName": "reporter",
                "RolePolicyList": [
                    {"PolicyName": name, "PolicyDocument": doc} for name, doc in inline
                ],
                "AttachedManagedPolicies": [{"PolicyArn": arn} for arn in attachments],
            }
        ],
        "Policies": list(policies),
    }


def _start(base, auth, managed=None):
    project = make_project()
    directory = create_project(project, base=base)
    full = save_full_snapshot(directory, project, [] if auth is None else [auth])
    sources = {AUTH: full} if auth is not None else {}
    if managed is not None:
        later = NOW + timedelta(seconds=1)
        sources[MANAGED] = save_full_snapshot(
            directory,
            project,
            [managed.model_copy(update={"collected_at": later})],
            kind="complement",
            parent=full,
            started_at=later,
        )
    started = call_tool(base, project.slug, "phase_start", phase_id="phase-5")
    assert "Phase started." in started
    return project.slug, directory, sources


def _tokens(sources):
    return {f"[[evidence:{snapshot}/{key}@global]]" for key, snapshot in sources.items()}


def _at_point(base, slug, sources):
    chunks = []
    page, total = 1, 1
    while page <= total:
        output = call_tool(base, slug, "phase_facts", item_id="5.3", page=page, detail=True)
        assert output.startswith(f"Page {page} of "), output
        assert len(output) <= 4096
        payload, *footer = evidence_footer(output)
        header, block = payload.split("\n", 1)
        body = untrusted_payload(block)
        total = int(header.rsplit(" ", 1)[1])
        assert set(footer) <= _tokens(sources)
        if match := re.search(r"Fact broad_permissions \(part \d+\):\n", body):
            chunks.append(body[match.end() :])
            assert set(footer) == _tokens(sources)
        page += 1
    assert chunks, "No broad_permissions fact on point 5.3"
    return json.loads("".join(chunks))


def test_broad_scope_and_restrictions_are_independent_saved_observations(tmp_path):
    synthetic_credential = "AKIAIOSFODNN7EXAMPLE"
    condition = {"StringEquals": {"aws:PrincipalTag/team": ["reporting", "audit"]}}
    deny = {
        "Sid": "BlockConfidential",
        "Effect": "Deny",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::synthetic-reports/confidential/*",
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    action_doc = {
        "Statement": [_allow(["s3:Get*", "s3:List?ucket"], REPORT, Sid=synthetic_credential), deny]
    }
    resource_doc = {"Statement": _allow("s3:GetObject", "*", Condition=condition)}
    exclusions = {"Statement": {"Effect": "Allow", "NotAction": "s3:*", "NotResource": REPORT}}
    policy = {
        "Arn": LOCAL_POLICY,
        "DefaultVersionId": "v2",
        "PolicyVersionList": [
            {"VersionId": "v1", "Document": {"Statement": _allow("*", "*")}},
            {"VersionId": "v2", "Document": {"Statement": _allow("s3:GetObject", REPORT)}},
        ],
    }
    slug, directory, sources = _start(
        tmp_path,
        entry(
            AUTH,
            "global",
            _gaad(
                [("ActionPattern", quote(json.dumps(action_doc), safe="")), ("Except", exclusions)],
                policies=[policy],
                attachments=[AWS_POLICY, LOCAL_POLICY],
            ),
        ),
        entry(MANAGED, "global", [{"Arn": AWS_POLICY, "Document": resource_doc}]),
    )
    before = read_logbook(directory).entries

    fact = _at_point(tmp_path, slug, sources)

    assert fact["coverage"] == "complete"
    assert synthetic_credential not in json.dumps(fact)
    assert "effective permissions are not evaluated" in fact["scope"]
    assert "not a least privilege judgment" in fact["scope"]
    policies = {row["policy"]: row for row in fact["policies"]}
    action, resource = policies["ActionPattern"], policies[AWS_POLICY]
    assert action["evidence_key"] == AUTH and resource["evidence_key"] == MANAGED
    assert action["allows"][0]["action_scope"]["wildcards"] == ["s3:Get*", "s3:List?ucket"]
    assert action["allows"][0]["resource_scope"]["wildcards"] == []
    assert action["allows"][0]["resource_scope"]["values"] == [REPORT]
    assert action["denies"][0]["sid"] == deny["Sid"]
    assert action["denies"][0]["condition"] == deny["Condition"]
    assert action["denies"][0]["action_scope"] == {
        "field": "Action",
        "wildcards": [],
        "explicit_action_count": 1,
    }
    assert action["denies"][0]["resource_scope"]["values"] == [deny["Resource"]]
    assert resource["other_wildcard_count"] == 0
    assert resource["full_control_wildcards"] == [
        {"statement": 1, "effect": "Allow", "resource_wildcards": ["*"], "condition": condition}
    ]
    assert policies[LOCAL_POLICY]["scope_observation"] == "scoped"
    assert policies[LOCAL_POLICY]["allows"][0]["resource_scope"]["values"] == [REPORT]
    except_stmt = policies["Except"]["allows"][0]
    assert policies["Except"]["scope_observation"] == "exclusions"
    for axis, field, values in (
        ("action_scope", "NotAction", ["s3:*"]),
        ("resource_scope", "NotResource", [REPORT]),
    ):
        assert except_stmt[axis] == {"field": field, "values": values, "wildcards": []}

    # The active-phase summary and its named fact reader also emit saved provenance.
    for tool, args in (("phase_facts", {}), ("read_evidence", {"fact": FACT})):
        payload, *footer = evidence_footer(call_tool(tmp_path, slug, tool, **args))
        assert "ActionPattern" in payload and AWS_POLICY in payload
        assert synthetic_credential not in payload
        assert set(footer) == _tokens(sources)
    for key, snapshot in sources.items():
        citation = SnapshotCitation(snapshot=snapshot, key=key, region="global")
        assert check_citation(directory, citation).status is CollectionStatus.collected
    status = call_tool(tmp_path, slug, "phase_status")
    assert "5.3 | Broad permissions | required | pending | -" in status
    assert read_logbook(directory).entries == before


def test_broad_scope_distinguishes_unavailable_and_malformed_from_scoped(tmp_path):
    unsupported = {"FutureOperator": {"aws:PrincipalTag/team": "reporting"}}
    variable = "arn:aws:s3:::synthetic-reports/${aws:username}/${*}.csv"
    slug, directory, sources = _start(
        tmp_path,
        entry(
            AUTH,
            "global",
            _gaad(
                [
                    ("Scoped", {"Statement": _allow("s3:GetObject", REPORT)}),
                    ("Unreadable", None),
                    ("NonObject", "null"),
                    ("Broken", {"Statement": {"Effect": "Allow", "Action": "s3:GetObject"}}),
                    ("Unresolved", {"Statement": _allow("s3:Get*", REPORT, Condition=unsupported)}),
                    ("Variable", {"Statement": _allow("s3:GetObject", variable)}),
                ],
                attachments=[AWS_POLICY],
            ),
        ),
        entry(MANAGED, "global", None, CollectionStatus.access_denied),
    )
    before = read_logbook(directory).entries

    fact = _at_point(tmp_path, slug, sources)

    assert fact["coverage"] == "partial"
    policies = {row["policy"]: row for row in fact["policies"]}
    assert policies["Scoped"]["scope_observation"] == "scoped"
    for name, status, reason in (
        ("Unreadable", "unavailable", "not saved"),
        ("NonObject", "malformed", "JSON object"),
        ("Broken", "malformed", "Resource"),
        (AWS_POLICY, "unavailable", "access_denied"),
    ):
        row = policies[name]
        assert row["document_status"] == status
        assert row["scope_observation"] == "unknown"
        assert reason in row["reason"]
    assert policies[AWS_POLICY]["evidence_key"] == MANAGED
    assert policies[AWS_POLICY]["assignees"] == [
        {"identity_kind": "role", "identity": "reporter", "route": "role"}
    ]
    allow = policies["Unresolved"]["allows"][0]
    assert allow["action_scope"]["wildcards"] == ["s3:Get*"]
    assert allow["condition"] == unsupported
    assert "unsupported condition operator" in allow["condition_gap"]
    variable_row = policies["Variable"]
    assert variable_row["scope_observation"] == "unknown"
    assert variable_row["allows"][0]["resource_scope"]["wildcards"] == []
    assert "not resolved" in variable_row["allows"][0]["scope_gap"]
    assert read_logbook(directory).entries == before


def test_large_broad_fact_does_not_displace_assignment_or_limits_from_phase_summary(tmp_path):
    document = {"Statement": _allow("s3:GetObject", [f"{REPORT}-{n}/*" for n in range(350)])}
    slug, _, sources = _start(tmp_path, entry(AUTH, "global", _gaad([("ManyPaths", document)])))

    summary, *footer = evidence_footer(call_tool(tmp_path, slug, "phase_facts"))

    assert '"permissions_limits"' in summary
    assert '"policy_assignments"' in summary
    assert '"broad_permissions"' in summary
    assert set(footer) == _tokens(sources)
    # The item read, unlike the bounded summary, can return the full fact in pages.
    fact = _at_point(tmp_path, slug, sources)
    assert fact["policies"][0]["allows"][0]["resource_scope"]["wildcards"][-1] == f"{REPORT}-349/*"


def test_broad_scope_keeps_verified_policy_when_managed_source_is_uncitable(tmp_path):
    slug, directory, sources = _start(
        tmp_path,
        entry(
            AUTH,
            "global",
            _gaad(
                [("VerifiedInline", {"Statement": _allow("s3:Get*", REPORT)})],
                attachments=[AWS_POLICY],
            ),
        ),
        entry(
            MANAGED,
            "global",
            [{"Arn": AWS_POLICY, "Document": {"Statement": _allow("s3:PutObject", "*")}}],
        ),
    )
    path = directory / "snapshots" / sources.pop(MANAGED) / "evidence" / MANAGED / "global.json"
    target = tmp_path / "synthetic-managed.json"
    path.rename(target)
    path.symlink_to(target)

    fact = _at_point(tmp_path, slug, sources)

    assert fact["coverage"] == "partial"
    policies = {row["policy"]: row for row in fact["policies"]}
    assert policies["VerifiedInline"]["scope_observation"] == "wildcard"
    assert policies[AWS_POLICY]["scope_observation"] == "unknown"
    assert "could not be verified" in policies[AWS_POLICY]["reason"]
    for tool, args in (("phase_facts", {}), ("read_evidence", {"fact": FACT})):
        payload, *footer = evidence_footer(call_tool(tmp_path, slug, tool, **args))
        assert "VerifiedInline" in payload and "s3:PutObject" not in payload
        assert set(footer) == _tokens(sources)


def test_broad_scope_does_not_project_assignees_from_uncitable_authorization(tmp_path):
    slug, directory, sources = _start(
        tmp_path,
        entry(AUTH, "global", _gaad(attachments=[AWS_POLICY])),
        entry(
            MANAGED,
            "global",
            [{"Arn": AWS_POLICY, "Document": {"Statement": _allow("s3:Get*", REPORT)}}],
        ),
    )
    auth = directory / "snapshots" / sources.pop(AUTH) / "evidence" / AUTH / "global.json"
    target = tmp_path / "synthetic-authorization.json"
    auth.rename(target)
    auth.symlink_to(target)

    fact = _at_point(tmp_path, slug, sources)
    assert fact["coverage"] == "partial"
    assert fact["coverage_gaps"] == [
        {"evidence_key": AUTH, "reason": "Saved source could not be verified."}
    ]
    (policy,) = fact["policies"]
    assert policy["policy"] == AWS_POLICY and policy["assignees"] == []
    payload, *footer = evidence_footer(call_tool(tmp_path, slug, "read_evidence", fact=FACT))
    assert '"assignees": []' in payload and "reporter" not in payload
    assert set(footer) == _tokens(sources)


@pytest.mark.parametrize("kind", ["missing", "denied", "malformed", "empty"])
def test_broad_scope_does_not_confuse_unknown_inventory_with_empty_inventory(tmp_path, kind):
    authorization = {
        "missing": None,
        "denied": entry(AUTH, "global", None, CollectionStatus.access_denied),
        "malformed": entry(AUTH, "global", []),
        "empty": entry(AUTH, "global", {**_gaad(), "RoleDetailList": []}),
    }[kind]
    slug, _, sources = _start(tmp_path, authorization)

    fact = _at_point(tmp_path, slug, sources)

    assert fact["policies"] == []
    if kind == "empty":
        assert fact["coverage"] == "complete"
        assert fact["coverage_gaps"] == []
    else:
        assert fact["coverage"] == "unavailable"
        assert {"missing": "not collected", "denied": "access_denied", "malformed": "malformed"}[
            kind
        ] in fact["coverage_gaps"][0]["reason"]


def test_compact_broad_fact_citation_supports_phase_closure(tmp_path):
    doc = {"Statement": _allow(["s3:Get*", "s3:ListBucket"], REPORT)}
    slug, directory, sources = _start(tmp_path, entry(AUTH, "global", _gaad([("Reports", doc)])))
    fact = _at_point(tmp_path, slug, sources)
    (policy,) = fact["policies"]
    assert policy["allows"][0]["action_scope"] == {
        "field": "Action",
        "wildcards": ["s3:Get*"],
        "explicit_action_count": 1,
    }
    key = policy["evidence_key"]
    citation = {"snapshot": sources[key], "key": key, "region": "global"}
    for number in range(1, 11):
        record_resolution(
            directory,
            "phase-5",
            f"5.{number}",
            "reviewed",
            basis="evidence" if number == 3 else "auditor_declaration",
            conclusion="Reviewed for the phase closure fixture.",
            citations=[citation] if number == 3 else [],
        )
    assert "Required progress: 10/10" in call_tool(tmp_path, slug, "phase_status")
    assert "phase-5 closed" in call_tool(tmp_path, slug, "phase_close")
