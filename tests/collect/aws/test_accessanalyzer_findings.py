"""Exercise ListFindings through real botocore with stubbed HTTP and on-disk evidence."""

import gzip
import json
from functools import partial
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_public_storage import response
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, FixedSession
from tests.facts.test_managed_exposure import ANALYZERS, FINDINGS

UPDATED = "2026-03-01T00:00:00Z"
PARTNER = "987654321098"
POLICY = '{"Statement":[{"Sid":"not-saved-policy-text","Effect":"Allow"}]}'


def analyzer(region, name, kind, status="ACTIVE"):
    return {
        "arn": f"arn:aws:access-analyzer:{region}:{ACCOUNT}:analyzer/{name}",
        "name": name,
        "type": kind,
        "status": status,
        "createdAt": UPDATED,
        "tags": {"excluded": "not-saved-tag"},
    }


ACCOUNT_ANALYZER = analyzer(WEST, "external-account", "ACCOUNT")
ORG_ANALYZER = analyzer(WEST, "external-org", "ORGANIZATION")


def finding(name, status="ACTIVE", public=False):
    return {
        "id": name,
        "resource": f"arn:aws:s3:::{name}",
        "resourceType": "AWS::S3::Bucket",
        "resourceOwnerAccount": ACCOUNT,
        "principal": {"AWS": "*" if public else PARTNER},
        "action": ["s3:GetObject"],
        "isPublic": public,
        "status": status,
        "updatedAt": UPDATED,
        "createdAt": UPDATED,
        "analyzedAt": UPDATED,
        "condition": {"aws:PrincipalOrgID": "not-saved-condition-value"},
        "policy": POLICY,
    }


def stub_snapshot(tmp_path, *, failure=None, extra=0, include_analyzers=False):
    calls = []
    keys = {ANALYZERS, FINDINGS} if include_analyzers else {FINDINGS}
    collectors = [c for c in default_collectors() if c.produces.keys() & keys]
    assert sum(FINDINGS in c.produces for c in collectors) == 1, "missing findings collector"

    def reply(region, request, **_):
        url = urlsplit(request.url)
        if request.method == "GET" and url.path == "/analyzer":
            query = parse_qs(url.query)
            calls.append((region, "ListAnalyzers", query))
            if region == EAST:
                assert not query
                payload = {"analyzers": [analyzer(EAST, "internal", "ACCOUNT_INTERNAL_ACCESS")]}
            elif query:
                assert query == {"nextToken": ["not-saved-analyzer-cursor"]}
                if failure == "analyzers":
                    return response(request, json.dumps({"__type": "AccessDeniedException"}), 403)
                payload = {
                    "analyzers": [
                        ORG_ANALYZER,
                        analyzer(WEST, "unused-org", "ORGANIZATION_UNUSED_ACCESS"),
                        analyzer(WEST, "internal-org", "ORGANIZATION_INTERNAL_ACCESS"),
                    ]
                }
            else:
                payload = {
                    "analyzers": [
                        ACCOUNT_ANALYZER,
                        analyzer(WEST, "unused", "ACCOUNT_UNUSED_ACCESS"),
                        analyzer(WEST, "disabled", "ACCOUNT", "DISABLED"),
                    ],
                    "nextToken": "not-saved-analyzer-cursor",
                }
        else:
            # This also fails if any unapproved API (including GetFinding) is called.
            assert (region, request.method, url.path) == (WEST, "POST", "/finding")
            params = json.loads(request.body)
            calls.append((region, "ListFindings", params))
            if params == {"analyzerArn": ACCOUNT_ANALYZER["arn"]}:
                payload = {"findings": [finding("public-assets", public=True)]}
            elif params == {"analyzerArn": ORG_ANALYZER["arn"]}:
                payload = {
                    "findings": [
                        finding("inactive-assets", "ARCHIVED"),
                        *(finding(f"zzz-{i:03}") for i in range(extra)),
                    ],
                    "nextToken": "not-saved-finding-cursor",
                }
            else:
                assert params == {
                    "analyzerArn": ORG_ANALYZER["arn"],
                    "nextToken": "not-saved-finding-cursor",
                }
                if failure == "findings":
                    problem = {"__type": "AccessDeniedException", "message": POLICY}
                    return response(request, json.dumps(problem), 403)
                payload = {} if failure == "malformed" else {"findings": [finding("shared-assets")]}
        return response(request, json.dumps(payload))

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for region in (WEST, EAST):
        client = clients["accessanalyzer", region] = session.client(
            "accessanalyzer", region_name=region
        )
        client.meta.events.register("before-send", partial(reply, region))
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=(WEST, EAST))
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    return tmp_path / "snapshots" / result.name, calls


def allowed(name, analyzer_arn, **kwargs):
    row = finding(name, **kwargs)
    return {
        **{
            key: row[key]
            for key in (
                "id",
                "resource",
                "resourceType",
                "resourceOwnerAccount",
                "principal",
                "action",
                "isPublic",
                "status",
                "updatedAt",
            )
        },
        "analyzerArn": analyzer_arn,
    }


@pytest.mark.parametrize("failure", [None, "analyzers", "findings", "malformed"])
def test_only_active_external_analyzers_are_listed_and_a_failed_page_is_a_region_gap(
    tmp_path, failure
):
    root, calls = stub_snapshot(tmp_path, failure=failure)
    assert calls == [
        (WEST, "ListAnalyzers", {}),
        (WEST, "ListAnalyzers", {"nextToken": ["not-saved-analyzer-cursor"]}),
        *(
            []
            if failure == "analyzers"
            else [
                (WEST, "ListFindings", {"analyzerArn": ACCOUNT_ANALYZER["arn"]}),
                (WEST, "ListFindings", {"analyzerArn": ORG_ANALYZER["arn"]}),
                (
                    WEST,
                    "ListFindings",
                    {
                        "analyzerArn": ORG_ANALYZER["arn"],
                        "nextToken": "not-saved-finding-cursor",
                    },
                ),
            ]
        ),
        (EAST, "ListAnalyzers", {}),
    ]
    west, east = (_saved(root, FINDINGS, region) for region in (WEST, EAST))
    assert (east["status"], east["data"]) == ("collected", [])
    if failure:
        assert west["status"] == ("error" if failure == "malformed" else "access_denied")
        assert west["data"] is None
    else:
        assert west["status"] == "collected"
        assert set(west["api_calls"]) == {
            "access-analyzer:ListAnalyzers",
            "access-analyzer:ListFindings",
        }
        assert west["data"] == [
            allowed("public-assets", ACCOUNT_ANALYZER["arn"], public=True),
            allowed("inactive-assets", ORG_ANALYZER["arn"], status="ARCHIVED"),
            allowed("shared-assets", ORG_ANALYZER["arn"]),
        ]
    archives = list(root.rglob("*.json.gz"))
    assert len(archives) == len(calls)
    for path in [*archives, *root.rglob("*.json"), *root.rglob("*.jsonl")]:
        content = (
            gzip.decompress(path.read_bytes()).decode()
            if path.suffix == ".gz"
            else path.read_text()
        )
        assert all(
            excluded not in content
            for excluded in ('"condition"', '"policy"', '"createdAt"', '"analyzedAt"', "not-saved-")
        ), path
    if failure != "analyzers":
        first, _, last = _archive(root, "accessanalyzer", "ListFindings", WEST)
        assert first["params"] == {"analyzerArn": ACCOUNT_ANALYZER["arn"]}
        row = allowed("public-assets", ACCOUNT_ANALYZER["arn"], public=True)
        del row["analyzerArn"]  # The raw page has analyzer provenance in params.
        assert first["response"] == {"findings": [row]}
        assert last["status"] == {"findings": "error", "malformed": "partial"}.get(
            failure, "success"
        )
