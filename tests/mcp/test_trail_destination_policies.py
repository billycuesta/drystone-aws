"""Review destination declarations and restrictions from saved evidence through MCP."""

from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.citations import SnapshotCitation, check_citation
from drystone.project.store import create_project
from tests.mcp.test_privilege_change import authorization, inline
from tests.mcp.test_reading import (
    AUTH,
    NOW,
    call_tool,
    entry,
    identity_user,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_security_control_permissions import (
    BUCKETS,
    KEY_POLICIES,
    LOG_GRANT,
    POINT,
    TRAILS,
    read_review,
)

EXTERNAL = "arn:aws:iam::210987654321:role/saved-external-role"
S3_ALLOW = {
    "Sid": "ExternalRole",
    "Effect": "Allow",
    "Principal": {"AWS": EXTERNAL},
    "Action": ["S3:DeleteObjectVersio?", "s3:GetObject"],
    "Resource": "arn:aws:s3:::example-logs/audit/*",
    "Condition": {"Bool": {"aws:SecureTransport": "true"}},
}
S3_DENY = {
    "Effect": "Deny",
    "NotPrincipal": {"AWS": [EXTERNAL], "Service": "cloudtrail.amazonaws.com"},
    "Action": "s3:DeleteObject",
    "NotResource": ["arn:aws:s3:::example-logs/other/*"],
}
KMS_ALLOW = {"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"}
UNRELATED = {**KMS_ALLOW, "Action": "kms:DescribeKey"}
LOCK = {
    "ObjectLockEnabled": "Enabled",
    "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 90}},
}


def _alias_expected(value):
    if isinstance(value, str):
        return value.replace("210987654321", "external-account-a")
    if isinstance(value, list):
        return [_alias_expected(item) for item in value]
    if isinstance(value, dict):
        return {key: _alias_expected(item) for key, item in value.items()}
    return value


def _trail(project, bucket, key):
    return {
        "TrailARN": f"arn:aws:cloudtrail:{project.regions[0]}:{project.account_id}:trail/{bucket}",
        "S3BucketName": bucket,
        "KmsKeyId": key,
    }


def _bucket(region, name="example-logs", **overrides):
    return {
        "bucket": name,
        "region": region,
        "status": "readable",
        "location": {"status": "readable"},
        "policy": {"status": "readable", "Policy": {"Statement": S3_ALLOW}},
        "versioning": {"status": "readable", "Status": "Enabled", "MFADelete": "Disabled"},
        "object_lock": {"status": "readable", "ObjectLockConfiguration": LOCK},
        **overrides,
    }


def _policy(name, statement, *, status="collected"):
    return {"PolicyName": name, "Status": status, "Document": {"Statement": statement}}


def _key(*policies):
    return {"KeyId": "local", "Status": "collected", "Policies": list(policies)}


def _citation(directory, snapshot, key, region):
    checked = check_citation(directory, SnapshotCitation(snapshot=snapshot, key=key, region=region))
    assert checked.exists and checked.status is CollectionStatus.collected
    return f"[[evidence:{snapshot}/{key}@{region}]]"


def _identity():
    return entry(
        AUTH,
        "global",
        authorization(identity_user("reviewer", UserPolicyList=[inline("Audit", LOG_GRANT)])),
    )


def test_destination_declarations_and_restrictions_keep_their_own_sources(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    region = project.regions[0]
    local = f"arn:aws:kms:{region}:{project.account_id}:key/local"
    # One declaration itself is wider than a page. Its scope and citation must survive paging.
    deny = {
        **S3_DENY,
        "Condition": {
            "StringLike": {
                "aws:PrincipalTag/Team": [f"audit-review-team-{n:03}" for n in range(160)]
            }
        },
    }
    statements = [S3_ALLOW, {**S3_ALLOW, "Action": "s3:GetObject"}, deny]
    full = save_full_snapshot(
        directory,
        project,
        (
            _identity(),
            entry(TRAILS, region, [_trail(project, "example-logs", local)]),
            entry(
                BUCKETS,
                "global",
                [
                    _bucket(
                        region, policy={"status": "readable", "Policy": {"Statement": statements}}
                    )
                ],
            ),
            entry(KEY_POLICIES, region, None, CollectionStatus.access_denied),
        ),
    )
    retry_time = NOW + timedelta(days=1)
    retry = save_full_snapshot(
        directory,
        project,
        (
            entry(
                KEY_POLICIES, region, [_key(_policy("default", [UNRELATED, KMS_ALLOW]))]
            ).model_copy(update={"collected_at": retry_time}),
        ),
        kind="complement",
        parent=full,
        started_at=retry_time,
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    logbook = directory / "logbook.jsonl"
    before = logbook.read_bytes()
    sources = {AUTH: full}
    fact, pages = read_review(tmp_path, project.slug, sources)
    assert pages > 2
    assert fact == read_review(tmp_path, project.slug, sources, tool="read_evidence")[0]
    bucket_source = _citation(directory, full, BUCKETS, "global")
    key_source = _citation(directory, retry, KEY_POLICIES, region)
    review = fact["trail_destinations"]
    (bucket,) = review["buckets"]
    (key,) = review["keys"]
    assert bucket["policy_review"]["declarations"] == [
        {"statement": 1, "declaration": _alias_expected(S3_ALLOW), "source": bucket_source},
        {"statement": 3, "declaration": _alias_expected(deny), "source": bucket_source},
    ]
    (policy,) = key["policy_reviews"]
    assert policy["policy"] == "default"
    assert policy["declarations"] == [
        {"statement": 2, "declaration": KMS_ALLOW, "source": key_source},
    ]
    assert bucket["restrictions"] == {
        name: {"status": "readable", "value": value, "source": bucket_source}
        for name, value in (
            ("versioning", "Enabled"),
            ("mfa_delete", "Disabled"),
            ("object_lock", LOCK),
        )
    }
    assert [row["identity"] for row in fact["assignments"]] == ["reviewer"]
    assert fact["assignments"][0]["effective_scope"] == "unconfirmed"
    assert "not evaluated" in review["scope"]
    summary = call_tool(tmp_path, project.slug, "phase_facts")
    assert EXTERNAL not in summary and "DefaultRetention" not in summary
    assert logbook.read_bytes() == before


def test_partial_policy_and_restriction_reads_keep_only_supported_observations(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    region = project.regions[0]
    prefix = f"arn:aws:kms:{region}:{project.account_id}:key/"
    refs = {
        "mixed": prefix + "local",
        "absent": prefix + "uncollected",
        "denied": f"arn:aws:kms:{region}:210987654321:key/local",
        "malformed": f"arn:aws:kms:ap-south-2:{project.account_id}:key/local",
        "uncollected": None,
    }
    bad = {**S3_ALLOW, "Principal": {"AWS": 7}}
    exclusion = {key: value for key, value in S3_DENY.items() if key != "Action"}
    exclusion["NotAction"] = "s3:GetObject"
    snapshots = (
        _identity(),
        entry(TRAILS, region, [_trail(project, bucket, key) for bucket, key in refs.items()]),
        entry(
            BUCKETS,
            "global",
            [
                _bucket(
                    region,
                    "mixed",
                    policy={
                        "status": "readable",
                        "Policy": {"Statement": [bad, S3_ALLOW, exclusion]},
                    },
                    versioning={"status": "readable", "Status": "Suspended"},
                    object_lock={"status": "denied"},
                ),
                _bucket(
                    region,
                    "absent",
                    policy={"status": "verified absence"},
                    object_lock={"status": "verified absence"},
                ),
                _bucket(
                    region, "denied", policy={"status": "denied"}, object_lock={"status": "missing"}
                ),
                _bucket(
                    region,
                    "malformed",
                    policy={"status": "readable", "Policy": {"Statement": bad}},
                    object_lock={
                        "status": "readable",
                        "ObjectLockConfiguration": {
                            "ObjectLockEnabled": "Enabled",
                            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Years": -1}},
                        },
                    },
                ),
            ],
        ),
        entry(
            KEY_POLICIES,
            region,
            [
                _key(
                    _policy("default", KMS_ALLOW),
                    _policy("bad", {"Effect": "Allow"}),
                    _policy("denied", KMS_ALLOW, status="access_denied"),
                )
            ],
        ),
    )
    full = save_full_snapshot(directory, project, snapshots)
    fact, _ = read_review(tmp_path, project.slug, {AUTH: full})
    review = fact["trail_destinations"]
    buckets = {row["bucket"]: row for row in review["buckets"]}
    for bucket, policy, lock in (
        ("mixed", "partial", "denied"),
        ("absent", "verified absence", "verified absence"),
        ("denied", "denied", "missing"),
        ("malformed", "malformed", "malformed"),
    ):
        row = buckets[bucket]
        assert row["policy_review"]["status"] == policy
        assert row["restrictions"]["object_lock"]["status"] == lock
        assert "value" not in row["restrictions"]["object_lock"]
    assert buckets["uncollected"]["status"] == "missing"
    assert "policy_review" not in buckets["uncollected"]
    mixed = buckets["mixed"]
    assert mixed["restrictions"]["versioning"]["value"] == "Suspended"
    assert mixed["restrictions"]["mfa_delete"]["status"] == "not reported"
    assert mixed["policy_review"]["declarations"][0]["declaration"] == _alias_expected(S3_ALLOW)
    assert {gap["statement"] for gap in mixed["policy_review"]["statement_gaps"]} == {1, 3}
    keys = {row["key"]: row for row in review["keys"]}
    assert keys[refs["absent"]]["status"] == "missing"
    for ref, limitation in (
        ("denied", "outside the audited account"),
        ("malformed", "outside confirmed regions"),
    ):
        assert keys[_alias_expected(refs[ref])]["status"] == limitation
        assert "policy_reviews" not in keys[_alias_expected(refs[ref])]
    policies = {row["policy"]: row for row in keys[refs["mixed"]]["policy_reviews"]}
    assert policies["default"]["declarations"][0]["declaration"] == KMS_ALLOW
    assert policies["bad"]["status"] == "malformed"
    assert policies["denied"]["status"] == "denied"
    assert not policies["bad"]["declarations"] and not policies["denied"]["declarations"]
    assert fact["observation"] == "security-control change signal observed"


@pytest.mark.parametrize("destination", [BUCKETS, KEY_POLICIES])
@pytest.mark.parametrize("corrupt", [False, True], ids=["missing", "unverified"])
def test_unavailable_destination_source_does_not_hide_the_other(tmp_path, destination, corrupt):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    region = project.regions[0]
    key = f"arn:aws:kms:{region}:{project.account_id}:key/local"
    full = save_full_snapshot(
        directory,
        project,
        [
            e
            for e in (
                _identity(),
                entry(TRAILS, region, [_trail(project, "example-logs", key)]),
                entry(BUCKETS, "global", [_bucket(region)]),
                entry(KEY_POLICIES, region, [_key(_policy("default", KMS_ALLOW))]),
            )
            if corrupt or e.key != destination
        ],
    )
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    if corrupt:
        where = "global" if destination == BUCKETS else region
        path = directory / "snapshots" / full / "evidence" / destination / f"{where}.json"
        path.write_text("Not a readable snapshot entry.", encoding="utf-8")
    sources = {AUTH: full}
    fact, _ = read_review(tmp_path, project.slug, sources)
    assert fact == read_review(tmp_path, project.slug, sources, tool="read_evidence")[0]
    review = fact["trail_destinations"]
    (bucket,) = review["buckets"]
    (key,) = review["keys"]
    status = "unverified source" if corrupt else "missing"
    if destination == BUCKETS:
        assert bucket["status"] == status and "source" not in bucket
        assert key["policy_reviews"][0]["declarations"][0]["declaration"] == KMS_ALLOW
    else:
        assert key["status"] == status and "source" not in key
        assert bucket["policy_review"]["declarations"][0]["declaration"] == _alias_expected(
            S3_ALLOW
        )
        assert bucket["restrictions"]["object_lock"]["value"] == LOCK
    assert fact["observation"] == "security-control change signal observed"
    assert "pending" in next(
        line
        for line in call_tool(
            tmp_path, project.slug, "phase_status", phase_id="phase-5"
        ).splitlines()
        if line.startswith(f"{POINT} |")
    )
