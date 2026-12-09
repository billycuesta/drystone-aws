"""Open Inspector findings retain only the closed field list, or invalidate the region."""

import gzip
import json

import boto3
import pytest
from botocore.awsrequest import AWSResponse

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, Body, FixedSession

KEY = "inspector2/findings"
MARKER = "inspector-finding-payload-must-not-be-archived"

FILTERS = {
    "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
    "awsAccountId": [{"comparison": "EQUALS", "value": ACCOUNT}],
}


def finding(severity="CRITICAL", resource_id="processor", resource_region=EAST, **extra):
    return {
        "findingArn": f"arn:aws:inspector2:{EAST}:{ACCOUNT}:finding/{MARKER}",
        "awsAccountId": ACCOUNT,
        "type": "PACKAGE_VULNERABILITY",
        "title": f"{MARKER}-title",
        "description": f"{MARKER}-description",
        "remediation": {"recommendation": {"text": f"{MARKER}-remediation"}},
        "severity": severity,
        "status": "ACTIVE",
        "firstObservedAt": "2026-01-01T00:00:00Z",
        "resources": [
            {
                "type": "AWS_LAMBDA_FUNCTION",
                "id": resource_id,
                "region": resource_region,
                "tags": {f"{MARKER}-tag": MARKER},
                "details": {},
            }
        ],
        "packageVulnerabilityDetails": {
            "vulnerabilityId": "CVE-2021-1234",
            "source": "AWS",
            "vulnerablePackages": [
                {
                    "name": "requests",
                    "version": "2.0.0",
                    "filePath": f"{MARKER}-path",
                    "remediation": f"{MARKER}-fix",
                    "fixedInVersion": "2.1.0",
                }
            ],
            "referenceUrls": [f"https://{MARKER}.example"],
        },
        "networkReachabilityDetails": {
            "openPortRange": {"begin": 22, "end": 22},
            "protocol": "TCP",
        },
        **extra,
    }


FULL_ROW = {
    "region": EAST,
    "resource_type": "AWS_LAMBDA_FUNCTION",
    "resource_id": "processor",
    "severity": "CRITICAL",
    "package": "requests",
    "vulnerability_id": "CVE-2021-1234",
}
# Absent or wrong-typed optional fields are omitted, never null.
MINIMAL_ROW = {"resource_type": "AWS_LAMBDA_FUNCTION", "resource_id": "minimal", "severity": "LOW"}
WORKER_ROW = {
    "region": EAST,
    "resource_type": "AWS_LAMBDA_FUNCTION",
    "resource_id": "worker",
    "severity": "HIGH",
    "package": "requests",
    "vulnerability_id": "CVE-2021-1234",
}


def test_finding_rows_omit_wrong_typed_optional_fields():
    from drystone.collect.aws.inspector_findings import _finding_rows

    rows = _finding_rows(
        {
            "severity": "LOW",
            "status": "ACTIVE",
            "resources": [{"type": "AWS_LAMBDA_FUNCTION", "id": "minimal", "region": 42}],
            "packageVulnerabilityDetails": {
                "vulnerabilityId": 42,
                "vulnerablePackages": [{"name": 42}, "junk", {"name": "ok-package"}],
            },
        }
    )
    assert rows == [
        {
            "resource_type": "AWS_LAMBDA_FUNCTION",
            "resource_id": "minimal",
            "severity": "LOW",
            "package": "ok-package",
        }
    ]


@pytest.mark.parametrize(
    "finding_data",
    [
        {"severity": 42},
        {"severity": "EXTREME"},
        {"status": "SUPPRESSED"},
        {"resources": []},
        {"resources": [{"type": "AWS_S3_BUCKET", "id": "bucket"}]},
        {"resources": [{"type": "AWS_LAMBDA_FUNCTION", "id": ""}]},
    ],
)
def test_finding_rows_reject_invalid_findings(finding_data):
    from drystone.collect.aws.inspector_findings import _finding_rows

    base = {
        "severity": "LOW",
        "status": "ACTIVE",
        "resources": [{"type": "AWS_LAMBDA_FUNCTION", "id": "processor"}],
    }
    base.update(finding_data)
    with pytest.raises(ValueError):
        _finding_rows(base)


@pytest.mark.parametrize("mode", ["enabled", "disabled", "failed_page", "invalid_page"])
def test_inspector_findings_snapshot_retains_only_closed_fields(tmp_path, mode):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client("inspector2", region_name=EAST)
    calls = []

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        body = json.loads(request.body)
        calls.append((operation, body))
        status = 200
        if operation == "BatchGetAccountStatus":
            response = {
                "accounts": [
                    {
                        "accountId": ACCOUNT,
                        "state": {"status": "DISABLED" if mode == "disabled" else "ENABLED"},
                    }
                ]
            }
        elif operation == "ListCoverage":
            assert mode != "disabled"
            response = {"coveredResources": []}
        else:
            assert operation == "ListFindings" and mode != "disabled"
            second = "nextToken" in body
            if mode == "failed_page" and second:
                status, response = 403, {"__type": "AccessDeniedException", "message": MARKER}
            elif mode == "invalid_page" and second:
                response = {"findings": [finding(severity=42)]}
            elif not second:
                response = {
                    "findings": [
                        finding(),
                        finding(
                            severity="LOW",
                            resource_id="minimal",
                            packageVulnerabilityDetails={},
                            resources=[
                                {
                                    "type": "AWS_LAMBDA_FUNCTION",
                                    "id": "minimal",
                                    "tags": {f"{MARKER}-tag": MARKER},
                                }
                            ],
                        ),
                    ],
                    "nextToken": "page-two",
                }
            else:
                response = {"findings": [finding(severity="HIGH", resource_id="worker")]}
        return AWSResponse(request.url, status, {}, Body(json.dumps(response).encode()))

    client.meta.events.register("before-send", reply)
    owners = [collector for collector in default_collectors() if KEY in collector.produces]
    assert len(owners) == 1
    context = CollectionContext(
        FixedSession({("inspector2", EAST): client}), ACCOUNT, regions=(EAST,)
    )
    result = take_snapshot(tmp_path, context, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    saved = json.loads((root / "evidence" / KEY / f"{EAST}.json").read_text())
    if mode == "disabled":
        assert [operation for operation, _ in calls] == ["BatchGetAccountStatus"]
        assert saved["status"] == "collected"
        assert saved["data"] == {"rows": []}
        assert saved["api_calls"] == ["inspector2:BatchGetAccountStatus"]
    else:
        assert [operation for operation, _ in calls] == [
            "BatchGetAccountStatus",
            "ListCoverage",
            "ListFindings",
            "ListFindings",
        ]
        assert calls[2][1]["filterCriteria"] == FILTERS
        assert calls[3][1]["nextToken"] == "page-two"
        if mode in {"failed_page", "invalid_page"}:
            assert saved["status"] == "error" and saved["data"] is None
        else:
            assert saved["status"] == "collected"
            assert saved["api_calls"] == [
                "inspector2:BatchGetAccountStatus",
                "inspector2:ListFindings",
            ]
            assert saved["data"] == {"rows": [MINIMAL_ROW, FULL_ROW, WORKER_ROW]}
    records = [
        json.loads(gzip.decompress(path.read_bytes()))
        for path in (root / "raw/inspector2/ListFindings").rglob("*.json.gz")
    ]
    assert len(records) == (0 if mode == "disabled" else 2)
    assert all(record["params"] == {} for record in records)
    for path in root.rglob("*.json.gz"):
        assert MARKER.encode() not in gzip.decompress(path.read_bytes()), path
    assert MARKER not in json.dumps(saved)
    assert verify_snapshot(root).ok
