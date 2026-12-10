"""Macie discovery snapshots use real botocore with stubbed HTTP."""

import gzip
import json

import pytest
from botocore.config import Config

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response

JOBS = "macie2/classification_jobs"
STATS = "macie2/finding_statistics"
REGION = "us-east-1"
OTHER = "us-west-2"
OFF = "eu-west-1"
LIST = "ListClassificationJobs"
STAT = "GetFindingStatistics"
MARKER = "synthetic-private-object-key-or-sample"
OBJECT_KEY_TYPE = "SensitiveData:S3Object/payroll-passport-scan.png"
DENIED_NOT_ENABLED = (
    "Macie is not enabled; request forbidden",
    "Macie not enabled: unauthorized",
    "explicit deny in SCP; macie is not enabled",
    "You are not allowed to call Macie; Macie is not enabled for caller",
    "Macie is not enabled. Permission to read denied by policy",
)
JOB_ONE = "0123456789abcdef0123456789abcdef"
JOB_TWO = "fedcba9876543210fedcba9876543210"


def _plain(path):
    data = path.read_bytes()
    return gzip.decompress(data) if path.suffix == ".gz" else data


def _job(job_id, **extra):
    return {
        "jobId": job_id,
        "jobStatus": "COMPLETE",
        "jobType": "ONE_TIME",
        "createdAt": "2026-01-02T03:04:05Z",
        "lastRunErrorStatus": {"code": "NONE"},
        "name": MARKER,
        "bucketDefinitions": [{"accountId": "000000000000", "buckets": [MARKER]}],
        "userPausedDetails": {"jobExpiresAt": "2026-02-01T00:00:00Z"},
        **extra,
    }


def _counts(group, mode):
    rows = {
        "type": [("SensitiveData:S3Object/Personal", 3), ("Policy:IAMUser/S3BucketPublic", 1)],
        "severity.description": [("High", 3), ("Low", 1)],
        "resourcesAffected.s3Bucket.name": [("example-data-bucket", 4)],
    }[group]
    if mode == "bad_group" and group == "type":
        rows = [(MARKER + " with spaces", 1)]
    if mode == "object_key_type" and group == "type":
        rows = [(OBJECT_KEY_TYPE, 1)]
    if mode == "bad_count" and group == "severity.description":
        rows = [("High", "many")]
    if mode == "duplicate" and group == "type":
        rows = [rows[0], rows[0]]
    return {"countsByGroup": [{"groupKey": key, "count": count} for key, count in rows]}


def capture(tmp_path, session, mode, not_enabled_text="Macie is not enabled."):
    seen = []

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        params = json.loads(request.body)
        seen.append((operation, params))
        status = 200
        if mode == "denied":
            status, body = 403, {"__type": "AccessDeniedException", "message": MARKER}
        elif mode == "not_enabled":
            status = 403
            body = {"__type": "AccessDeniedException", "message": not_enabled_text}
        elif operation == LIST:
            if "nextToken" not in params:
                body = {"items": [_job(JOB_ONE)], "nextToken": MARKER}
                if mode == "empty":
                    body = {"items": []}
            else:
                body = {"items": [_job(JOB_TWO, jobStatus="RUNNING", jobType="SCHEDULED")]}
                if mode == "invalid_job":
                    body = {"items": [{"jobId": MARKER + " spaced"}]}
                elif mode == "repeat":
                    body["nextToken"] = MARKER
                elif mode == "duplicate_job":
                    body = {"items": [_job(JOB_ONE)]}
        else:
            body = {"countsByGroup": []} if mode == "empty" else _counts(params["groupBy"], mode)
            if mode == "stats_denied":
                status, body = 403, {"__type": "AccessDeniedException", "message": MARKER}
        if mode == "stats_denied" and operation == LIST:
            status = 200
        return response(request, json.dumps(body), status)

    def quiet(request, **_):
        return response(request, json.dumps({"items": [], "countsByGroup": []}))

    clients = {}
    for region, stub in ((REGION, reply), (OTHER, quiet)):
        client = session.client(
            "macie2", region_name=region, config=Config(retries={"max_attempts": 0})
        )
        client.meta.events.register("before-send", stub)
        clients["macie2", region] = client
    ctx, _ = context(clients, (REGION, OTHER))
    owners = [c for c in default_collectors() if JOBS in c.produces]
    assert len(owners) == 1, "missing Macie discovery collector"
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    return root, seen, {k: _saved(root, k, REGION) for k in (JOBS, STATS)}


def test_discovery_collector_declares_only_metadata_and_aggregate_reads(tmp_path, session):
    root, seen, saved = capture(tmp_path, session, "ok")
    assert saved[JOBS]["api_calls"] == ["macie2:ListClassificationJobs"]
    assert saved[STATS]["api_calls"] == ["macie2:GetFindingStatistics"]
    assert verify_snapshot(root).ok


def test_discovery_reads_are_paginated_closed_and_never_keep_free_text(tmp_path, session):
    root, seen, saved = capture(tmp_path, session, "ok")
    jobs = [call for call in seen if call[0] == LIST]
    assert [("nextToken" in params) for _, params in jobs] == [False, True]
    assert jobs[1][1]["nextToken"] == MARKER
    stats = [params for op, params in seen if op == STAT]
    assert [p["groupBy"] for p in stats] == [
        "type",
        "severity.description",
        "resourcesAffected.s3Bucket.name",
    ]
    assert all(
        p["findingCriteria"] == {"criterion": {"archived": {"eq": ["false"]}}} for p in stats
    )
    assert saved[JOBS]["status"] == "collected"
    assert saved[JOBS]["data"] == [
        {
            "JobId": JOB_ONE,
            "JobStatus": "COMPLETE",
            "JobType": "ONE_TIME",
            "CreatedAt": "2026-01-02T03:04:05Z",
            "LastRunError": False,
        },
        {
            "JobId": JOB_TWO,
            "JobStatus": "RUNNING",
            "JobType": "SCHEDULED",
            "CreatedAt": "2026-01-02T03:04:05Z",
            "LastRunError": False,
        },
    ]
    assert saved[STATS]["status"] == "collected"
    assert saved[STATS]["data"] == {
        "ByType": [
            {"Key": "Policy:IAMUser/S3BucketPublic", "Count": 1},
            {"Key": "SensitiveData:S3Object/Personal", "Count": 3},
        ],
        "BySeverity": [{"Key": "High", "Count": 3}, {"Key": "Low", "Count": 1}],
        "ByBucket": [{"Key": "example-data-bucket", "Count": 4}],
    }
    raw = _archive(root, "macie2", LIST, REGION) + _archive(root, "macie2", STAT, REGION)
    assert MARKER not in json.dumps([saved, raw])
    assert all(record["response_metadata"] == {} for record in raw)
    assert [r["params"] for r in _archive(root, "macie2", STAT, REGION)] == [
        {"groupBy": group}
        for group in ("type", "severity.description", "resourcesAffected.s3Bucket.name")
    ]
    assert all(r["params"] == {} for r in _archive(root, "macie2", LIST, REGION))


@pytest.mark.parametrize(
    "mode", ["empty", "denied", "invalid_job", "repeat", "duplicate_job", "stats_denied"]
)
def test_discovery_failed_or_invalid_page_invalidates_the_region(tmp_path, session, mode):
    root, seen, saved = capture(tmp_path, session, mode)
    assert MARKER not in json.dumps(saved)
    if mode == "empty":
        assert saved[JOBS]["status"] == saved[STATS]["status"] == "collected"
        assert saved[JOBS]["data"] == []
        assert saved[STATS]["data"] == {"ByType": [], "BySeverity": [], "ByBucket": []}
    elif mode == "stats_denied":
        assert saved[JOBS]["status"] == "collected"
        assert saved[STATS]["status"] == "access_denied" and saved[STATS]["data"] is None
    elif mode == "denied":
        assert {saved[JOBS]["status"], saved[STATS]["status"]} == {"access_denied"}
        assert saved[JOBS]["data"] is None and saved[STATS]["data"] is None
    else:
        assert saved[JOBS]["status"] == "error" and saved[JOBS]["data"] is None
    assert _saved(root, JOBS, OTHER)["data"] == []
    assert verify_snapshot(root).ok


@pytest.mark.parametrize("mode", ["bad_group", "bad_count", "duplicate", "object_key_type"])
def test_discovery_invalid_aggregate_is_never_saved(tmp_path, session, mode):
    root, _, saved = capture(tmp_path, session, mode)
    assert saved[STATS]["status"] == "error" and saved[STATS]["data"] is None
    assert saved[JOBS]["status"] == "collected"
    assert MARKER not in json.dumps(saved)
    assert OBJECT_KEY_TYPE not in json.dumps(saved)
    assert not any(OBJECT_KEY_TYPE.encode() in _plain(p) for p in root.rglob("*") if p.is_file())
    assert verify_snapshot(root).ok


@pytest.mark.parametrize("message", DENIED_NOT_ENABLED)
def test_discovery_denied_message_mentioning_not_enabled_is_a_gap(tmp_path, session, message):
    root, seen, saved = capture(tmp_path, session, "not_enabled", message)
    for key in (JOBS, STATS):
        assert saved[key]["status"] == "access_denied" and saved[key]["data"] is None
    assert verify_snapshot(root).ok


@pytest.mark.parametrize(
    "message", ["Macie is not enabled for this account.", " macie IS not enabled "]
)
def test_discovery_exact_not_enabled_text_still_disables(tmp_path, session, message):
    _, _, saved = capture(tmp_path, session, "not_enabled", message)
    assert saved[JOBS]["status"] == saved[STATS]["status"] == "service_disabled"


def test_discovery_not_enabled_is_service_disabled_not_empty(tmp_path, session):
    root, seen, saved = capture(tmp_path, session, "not_enabled")
    assert [status for status in (saved[JOBS]["status"], saved[STATS]["status"])] == [
        "service_disabled",
        "service_disabled",
    ]
    assert saved[JOBS]["data"] is None and saved[STATS]["data"] is None
    # The disabled answer to the first read spares the aggregate reads in that region.
    assert [op for op, _ in seen] == [LIST]
    assert verify_snapshot(root).ok
