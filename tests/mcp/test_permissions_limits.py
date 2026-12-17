import json
import re
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.logbook.store import read_logbook
from drystone.project.store import create_project
from tests.mcp.test_reading import (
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

FACT = "drystone.facts.iam.permissions_limits:permissions_limits"
AUTH = "iam/authorization_details"
MANAGED = "iam/managed_policy_documents"
ORG = "organizations/organization"
SCPS = "organizations/effective_scps"
ACCOUNT = "123456789012"
MANAGEMENT = "111122223333"
LOCAL = f"arn:aws:iam::{ACCOUNT}:policy/team/Boundary"
AWS = "arn:aws:iam::aws:policy/ExampleBoundary"
MISSING = "arn:aws:iam::aws:policy/NotSaved"
DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}],
}


def boundary(arn):
    return {"PermissionsBoundaryArn": arn, "PermissionsBoundaryType": "PermissionsBoundaryPolicy"}


def org(management=MANAGEMENT):
    return {"organization_id": "o-abcdefghij", "management_account_id": management}


def scp_chain(**fields):
    return {
        "account_id": ACCOUNT,
        "management_account_id": MANAGEMENT,
        "chain": [
            {
                "TargetId": ACCOUNT,
                "Type": "ACCOUNT",
                "Policies": [{"Id": "p-reporting", "Name": "Reporting", "Content": DOC}],
            },
            {
                "TargetId": "ou-abcd-abcdefgh",
                "Type": "ORGANIZATIONAL_UNIT",
                "Policies": [
                    {
                        "Id": "p-restrict1",
                        "Name": "LimitBucketRemoval",
                        "Content": {
                            "Statement": [
                                {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}
                            ]
                        },
                    }
                ],
            },
            {
                "TargetId": "r-abcd",
                "Type": "ROOT",
                "Policies": [
                    {
                        "Id": "p-FullAWSAccess",
                        "Name": "FullAWSAccess",
                        "Content": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                        },
                    }
                ],
            },
        ],
        **fields,
    }


def limits_project(base, entries, complement=()):
    project = make_project(language="es")
    directory = create_project(project, base=base)
    full = save_full_snapshot(directory, project, entries)
    sources = {item.key: full for item in entries}
    if complement:
        later = NOW + timedelta(seconds=1)
        name = save_full_snapshot(
            directory,
            project,
            [item.model_copy(update={"collected_at": later}) for item in complement],
            kind="complement",
            parent=full,
            started_at=later,
        )
        sources.update({item.key: name for item in complement})
    assert "Phase started." in call_tool(base, project.slug, "phase_start", phase_id="phase-5")
    return project.slug, directory, sources


def tokens(sources):
    return {f"[[evidence:{snapshot}/{key}@global]]" for key, snapshot in sources.items()}


def read_limits(base, slug, sources):
    parts, page, total = [], 1, 1
    while page <= total:
        output = call_tool(base, slug, "phase_facts", item_id="5.8", page=page, detail=True)
        assert "Item 5.8 | Evidence status and facts" in output, output
        assert len(output) <= 4096
        payload, *footer = evidence_footer(output)
        header, block = payload.split("\n", 1)
        total = int(header.rsplit(" ", 1)[1])
        body = untrusted_payload(block)
        if match := re.search(r"Fact permissions_limits \(part \d+\):\n", body):
            parts.append(body[match.end() :])
            assert set(footer) == tokens(sources)
        page += 1
    assert parts, f"No permissions limits fact: {body}"
    return json.loads("".join(parts))


def test_saved_boundaries_and_scp_chain_keep_separate_sources_and_do_not_write(tmp_path):
    auth = {
        "UserDetailList": [
            identity_user("alice", PermissionsBoundary=boundary(LOCAL)),
            identity_user("bob", PermissionsBoundary=boundary(MISSING)),
            identity_user("carol"),
        ],
        "GroupDetailList": [],
        "RoleDetailList": [identity_role("jobs/reporter", PermissionsBoundary=boundary(AWS))],
        "Policies": [
            {
                "Arn": LOCAL,
                "DefaultVersionId": "v2",
                "PolicyVersionList": [
                    {"VersionId": "v1", "IsDefaultVersion": False, "Document": {}},
                    {"VersionId": "v2", "IsDefaultVersion": True, "Document": DOC},
                ],
            }
        ],
    }
    slug, directory, sources = limits_project(
        tmp_path,
        [entry(AUTH, "global", auth), entry(ORG, "global", org())],
        [
            entry(MANAGED, "global", [{"Arn": AWS, "DefaultVersionId": "v1", "Document": DOC}]),
            entry(SCPS, "global", scp_chain()),
        ],
    )
    before = read_logbook(directory).entries

    result = read_limits(tmp_path, slug, sources)

    assert "effective permissions are not evaluated" in result["scope"]
    assert "Resource control policies" in result["scope"]
    boundaries = result["permissions_boundaries"]
    assert boundaries["attachment_coverage"] == "complete"
    rows = {row["identity"]: row for row in boundaries["identities"]}
    for name, arn, kind, status, source in (
        ("alice", LOCAL, "user", "readable", AUTH),
        ("bob", MISSING, "user", "unavailable", MANAGED),
        ("reporter", AWS, "role", "readable", MANAGED),
    ):
        row = rows[name]
        assert (row["identity_kind"], row["attachment"], row["policy_arn"]) == (
            kind,
            "attached",
            arn,
        )
        assert row["attachment_evidence"] == AUTH
        assert (row["document"]["status"], row["document"]["evidence_key"]) == (status, source)
    assert "not found" in rows["bob"]["document"]["reason"]
    assert rows["carol"]["attachment"] == "not attached"
    scps = result["service_control_policies"]
    assert (scps["applicability"], scps["coverage"], scps["account_context"]) == (
        "applicable",
        "complete",
        "member",
    )
    assert [(p["target_type"], p["target_id"], p["policy_id"]) for p in scps["policies"]] == [
        ("ACCOUNT", ACCOUNT, "p-reporting"),
        ("ORGANIZATIONAL_UNIT", "ou-abcd-abcdefgh", "p-restrict1"),
        ("ROOT", "r-abcd", "p-FullAWSAccess"),
    ]
    assert scps["policies"][1]["policy_name"] == "LimitBucketRemoval"
    assert all(
        p["applicability"] == "applicable"
        and p["document"] == {"status": "readable", "evidence_key": SCPS}
        for p in scps["policies"]
    )
    for tool, args in (
        ("phase_facts", {"detail": True}),
        ("read_evidence", {"fact": FACT, "detail": True}),
    ):
        text, *footer = evidence_footer(call_tool(tmp_path, slug, tool, **args))
        assert "LimitBucketRemoval" in text and LOCAL in text
        assert set(footer) == tokens(sources)
    for key, snapshot in sources.items():
        check = check_citation(
            directory, SnapshotCitation(snapshot=snapshot, key=key, region="global")
        )
        assert check.exists and check.status is CollectionStatus.collected
    assert read_logbook(directory).entries == before
    assert "5.8 | Permissions limits | required | pending" in call_tool(
        tmp_path, slug, "phase_status"
    )


@pytest.mark.parametrize(
    ("context", "chain", "status", "applicability", "account_context", "reason"),
    [
        (None, None, None, "unknown", "unknown", "not collected"),
        (org(), None, CollectionStatus.access_denied, "unknown", "member", "access_denied"),
        (None, None, CollectionStatus.service_disabled, "unknown", "unknown", "service_disabled"),
        (None, None, CollectionStatus.error, "unknown", "unknown", "error"),
        ({}, {"chain": []}, None, "unknown", "unknown", "malformed"),
        (None, scp_chain(account_id="999988887777"), None, "unknown", "unknown", "audited account"),
        (
            None,
            {"account_id": ACCOUNT, "management_account_id": None, "chain": []},
            None,
            "not applicable",
            "standalone",
            "standalone",
        ),
        (
            {"organization_id": None, "management_account_id": None},
            None,
            CollectionStatus.access_denied,
            "not applicable",
            "standalone",
            "standalone",
        ),
        (
            org(ACCOUNT),
            None,
            CollectionStatus.access_denied,
            "not applicable",
            "management",
            "management account",
        ),
        (
            None,
            scp_chain(management_account_id=ACCOUNT),
            None,
            "not applicable",
            "management",
            "management account",
        ),
        (org(ACCOUNT), scp_chain(), None, "unknown", "unknown", "conflict"),
    ],
)
def test_scp_non_applicability_requires_positive_saved_evidence(
    tmp_path, context, chain, status, applicability, account_context, reason
):
    entries = []
    if context is not None:
        entries.append(entry(ORG, "global", context))
    if status is not None:
        entries.append(entry(SCPS, "global", None, status))
    elif chain is not None:
        entries.append(entry(SCPS, "global", chain))
    slug, _, sources = limits_project(tmp_path, entries)

    result = read_limits(tmp_path, slug, sources)

    assert result["permissions_boundaries"]["attachment_coverage"] == "unknown"
    scps = result["service_control_policies"]
    assert (scps["applicability"], scps["account_context"]) == (applicability, account_context)
    assert scps["coverage"] != "complete"
    assert reason in " ".join(scps["reasons"]).lower()
    if reason == "audited account":
        assert scps["policies"] == []
    if account_context == "management":
        assert all(p["applicability"] == "not applicable" for p in scps["policies"])


@pytest.mark.parametrize(
    "gap",
    [
        "missing-root",
        "missing-document",
        "malformed-document",
        "literal-null",
        "encoded-null",
        "empty-chain-policies",
    ],
)
def test_incomplete_scp_preserves_readable_rows_without_claiming_absence(tmp_path, gap):
    chain = scp_chain()
    root = chain["chain"][-1]
    if gap == "missing-root":
        chain["chain"].pop()
    elif gap == "missing-document":
        root["Policies"][0].pop("Content")
    elif gap == "malformed-document":
        root["Policies"][0]["Content"] = {"Statement": []}
    elif gap in ("literal-null", "encoded-null"):
        root["Policies"][0]["Content"] = "null" if gap == "literal-null" else "%6E%75%6C%6C"
    else:
        for target in chain["chain"]:
            target["Policies"] = []
    slug, _, sources = limits_project(tmp_path, [entry(SCPS, "global", chain)])

    scps = read_limits(tmp_path, slug, sources)["service_control_policies"]

    if gap == "empty-chain-policies":
        assert (scps["applicability"], scps["coverage"]) == ("unknown", "unknown")
        assert scps["policies"] == []
        assert scps["reasons"]
    else:
        assert scps["coverage"] == "partial"
        assert scps["policies"][1]["policy_id"] == "p-restrict1"
        assert scps["policies"][1]["document"]["status"] == "readable"
        if gap == "missing-root":
            assert scps["applicability"] == "unknown"
            assert scps["policies"][1]["applicability"] == "unknown"
            assert "root" in " ".join(scps["reasons"]).lower()
        else:
            document = scps["policies"][2]["document"]
            assert scps["applicability"] == "applicable"
            assert document["status"] == (
                "unavailable" if gap == "missing-document" else "malformed"
            )
            assert document["reason"]
            if gap in ("literal-null", "encoded-null"):
                assert document["reason"] == "policy document must be a JSON object"
                assert document["evidence_key"] == SCPS


def test_malformed_iam_keeps_attachment_and_distinguishes_denied_document(tmp_path):
    auth = {
        "UserDetailList": [
            identity_user("alice", PermissionsBoundary=boundary(AWS)),
            identity_user("bob", PermissionsBoundary={}),
            None,
        ],
    }
    slug, _, sources = limits_project(
        tmp_path,
        [
            entry(AUTH, "global", auth),
            entry(MANAGED, "global", None, CollectionStatus.access_denied),
        ],
    )

    boundaries = read_limits(tmp_path, slug, sources)["permissions_boundaries"]

    assert boundaries["attachment_coverage"] == "partial"
    reasons = " ".join(boundaries["reasons"])
    assert "RoleDetailList" in reasons and "UserDetailList" in reasons
    rows = {row["identity"]: row for row in boundaries["identities"]}
    assert rows["alice"]["attachment"] == "attached"
    assert rows["alice"]["document"]["status"] == "unavailable"
    assert "access_denied" in rows["alice"]["document"]["reason"]
    assert rows["bob"]["attachment"] == "unknown"


def test_boundary_fact_pages_keep_citations_and_mask_synthetic_secret(tmp_path):
    synthetic_credential = "AKIAIOSFODNN7EXAMPLE"
    auth = {
        "UserDetailList": [
            identity_user(f"reviewer-{i}", PermissionsBoundary=boundary(LOCAL)) for i in range(12)
        ],
        "RoleDetailList": [identity_role(synthetic_credential)],
        "Policies": [
            {
                "Arn": LOCAL,
                "DefaultVersionId": "v1",
                "PolicyVersionList": [{"VersionId": "v1", "Document": {"Statement": []}}],
            }
        ],
    }
    slug, _, sources = limits_project(tmp_path, [entry(AUTH, "global", auth)])

    first = call_tool(tmp_path, slug, "phase_facts", item_id="5.8", page=1)
    assert first.startswith("Page 1 of ") and not first.startswith("Page 1 of 1\n")
    result = read_limits(tmp_path, slug, sources)

    assert synthetic_credential not in json.dumps(result)
    rows = result["permissions_boundaries"]["identities"]
    assert len(rows) == 13
    assert rows[-1]["attachment"] == "not attached"
    assert rows[0]["attachment"] == "attached"
    assert rows[0]["document"]["status"] == "malformed"
    assert rows[0]["document"]["evidence_key"] == AUTH


def test_uncitable_scp_does_not_hide_citable_iam_or_org_context(tmp_path):
    auth = {
        "UserDetailList": [identity_user("alice", PermissionsBoundary=boundary(LOCAL))],
        "RoleDetailList": [],
    }
    slug, directory, sources = limits_project(
        tmp_path,
        [
            entry(AUTH, "global", auth),
            entry(ORG, "global", org(ACCOUNT)),
            entry(SCPS, "global", scp_chain()),
        ],
    )
    path = directory / "snapshots" / sources.pop(SCPS) / "evidence" / SCPS / "global.json"
    target = tmp_path / "synthetic-scp.json"
    path.rename(target)
    path.symlink_to(target)

    fact = read_limits(tmp_path, slug, sources)

    assert fact["permissions_boundaries"]["identities"][0]["policy_arn"] == LOCAL
    scps = fact["service_control_policies"]
    assert scps["applicability"] == "not applicable"
    assert scps["policies"] == []
    assert "could not be verified" in " ".join(scps["reasons"])
    for tool, args in (
        ("phase_facts", {"detail": True}),
        ("read_evidence", {"fact": FACT, "detail": True}),
    ):
        text, *footer = evidence_footer(call_tool(tmp_path, slug, tool, **args))
        assert LOCAL in text and "p-restrict1" not in text
        assert set(footer) == tokens(sources)
