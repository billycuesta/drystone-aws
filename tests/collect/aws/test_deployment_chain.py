"""Exercise deployment settings through botocore and the raw snapshot recorder."""

import json
from gzip import decompress

import pytest
from botocore.config import Config

from drystone.collect.aws import default_collectors
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_ecs import REGION
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response

PIPELINES = "codepipeline/pipelines"
PROJECTS = "codebuild/projects"
PRIVATE = "must-not-be-persisted"
TOKEN = "opaque-pagination-token"


@pytest.mark.parametrize(
    "mode",
    [
        "ok",
        "empty",
        "failed_page",
        "bad_token",
        "repeat_token",
        "bad_list",
        "failed_detail",
        "mismatch",
        "fields",
    ],
)
@pytest.mark.parametrize(
    "service,key,listing,detail",
    [
        ("codepipeline", PIPELINES, "ListPipelines", "GetPipeline"),
        ("codebuild", PROJECTS, "ListProjects", "BatchGetProjects"),
    ],
)
def test_deployment_snapshot_is_paged_and_closed(
    tmp_path, session, mode, service, key, listing, detail
):
    seen = []
    pipeline = service == "codepipeline"
    member = "pipelines" if pipeline else "projects"
    name_a, name_b = "app-first", "app-second"

    def reply(request, **_):
        operation = request.headers["X-Amz-Target"].decode().split(".")[-1]
        params = json.loads(request.body)
        seen.append((operation, params))
        status = 200
        if operation == listing:
            if not params:
                rows = [] if mode == "empty" else [{"name": name_a}] if pipeline else [name_a]
                payload = {member: rows}
                if mode != "empty":
                    payload["nextToken"] = [] if mode == "bad_token" else TOKEN
            else:
                assert params == {"nextToken": TOKEN}
                payload = {member: [{"name": name_b}] if pipeline else [name_b]}
                if mode == "repeat_token":
                    payload["nextToken"] = TOKEN
                if mode == "bad_list":
                    payload = {member: [{"name": []}] if pipeline else [{}]}
                if mode == "failed_page":
                    status, payload = 403, {"__type": "AccessDeniedException", "message": PRIVATE}
        else:
            assert operation == detail
            if mode == "failed_detail":
                return response(
                    request,
                    json.dumps({"__type": "AccessDeniedException", "message": PRIVATE}),
                    403,
                )
            if pipeline:
                name = params["name"]
                actions = [
                    {
                        "name": PRIVATE,
                        "actionTypeId": {
                            "category": "Source",
                            "owner": "AWS",
                            "provider": [] if mode == "fields" else "CodeStarSourceConnection",
                        },
                        "configuration": {"FullRepositoryId": PRIVATE, "OAuthToken": PRIVATE},
                    }
                ]
                if name == name_a:
                    actions.append(
                        {
                            "actionTypeId": {
                                "category": "Approval",
                                "owner": "AWS",
                                "provider": "Manual",
                            }
                        }
                    )
                else:
                    actions.append(
                        {
                            "actionTypeId": {
                                "category": "Build",
                                "owner": "AWS",
                                "provider": "Manual",
                            }
                        }
                    )
                payload = {
                    "pipeline": {
                        "name": PRIVATE if mode == "mismatch" else name,
                        "roleArn": PRIVATE,
                        "stages": [{"name": PRIVATE, "actions": actions}],
                    },
                    "metadata": {"pipelineArn": PRIVATE},
                }
            else:
                assert params == {"names": [name_a, name_b]}
                payload = {
                    "projects": [
                        {
                            "name": name_b,
                            "source": {
                                "type": PRIVATE if mode == "fields" else "CODEPIPELINE",
                                "location": PRIVATE,
                                "buildspec": PRIVATE,
                            },
                            "environment": {
                                "privilegedMode": "true" if mode == "fields" else False,
                                "environmentVariables": [{"name": PRIVATE, "value": PRIVATE}],
                                "registryCredential": {"credential": PRIVATE},
                            },
                            "tags": [{"key": PRIVATE, "value": PRIVATE}],
                        },
                        {
                            "name": name_a,
                            "source": {
                                "type": "GITHUB",
                                "auth": {"resource": PRIVATE},
                                "buildspec": PRIVATE,
                            },
                            "secondarySources": [{"type": "S3", "location": PRIVATE}],
                            "environment": {"privilegedMode": True},
                        },
                    ]
                }
                if mode == "mismatch":
                    payload["projects"].pop()
                    payload["projectsNotFound"] = [name_a]
        return response(request, json.dumps(payload), status)

    client = session.client(service, region_name=REGION, config=Config(retries={"max_attempts": 0}))
    client.meta.events.register("before-send", reply)
    ctx, _ = context({(service, REGION): client}, (REGION,))
    owners = [collector for collector in default_collectors() if key in collector.produces]
    assert len(owners) == 1, f"missing collector for {key}"
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    saved = _saved(root, key, REGION)
    lists = _archive(root, service, listing, REGION)
    details = _archive(root, service, detail, REGION)
    for path in root.rglob("*"):
        if path.is_file():
            body = decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
            assert PRIVATE.encode() not in body and TOKEN.encode() not in body, path
    assert saved["api_calls"] == [f"{service}:{op}" for op in (listing, detail)]
    if mode == "bad_token":
        assert lists[0]["response"] is None and lists[0]["status"] == "partial"
    else:
        assert lists[0]["response"] == {member: [] if mode == "empty" else [name_a]}
    if mode == "empty":
        assert saved["status"] == "collected" and saved["data"] == []
        assert seen == [(listing, {})]
    elif mode not in {"ok", "fields"}:
        assert saved["status"] in {"error", "access_denied"} and saved["data"] is None
        if mode not in {"failed_detail", "mismatch"}:
            assert not details
    else:
        assert seen == [
            (listing, {}),
            (listing, {"nextToken": TOKEN}),
            *(
                [(detail, {"name": name_a}), (detail, {"name": name_b})]
                if pipeline
                else [(detail, {"names": [name_a, name_b]})]
            ),
        ]
        if pipeline:
            sources = [{}] if mode == "fields" else [{"provider": "CodeStarSourceConnection"}]
            expected = [
                {"name": name_a, "manualApproval": True, "sources": sources},
                {"name": name_b, "manualApproval": False, "sources": sources},
            ]
            assert [row["response"] for row in details] == [{"pipeline": row} for row in expected]
        else:
            expected = [
                {
                    "name": name_a,
                    "privilegedMode": True,
                    "sources": [{"type": "GITHUB"}, {"type": "S3"}],
                },
                {
                    "name": name_b,
                    "sources": [{}],
                    **(
                        {}
                        if mode == "fields"
                        else {"privilegedMode": False, "sources": [{"type": "CODEPIPELINE"}]}
                    ),
                },
            ]
            assert [row["response"] for row in details] == [{"projects": expected}]
        assert saved["status"] == "collected" and saved["data"] == expected


def test_codebuild_batches_all_projects(tmp_path, session):
    names = [f"build-{i:03d}" for i in range(101)]
    seen = []

    def reply(request, **_):
        operation = request.headers["X-Amz-Target"].decode().split(".")[-1]
        params = json.loads(request.body)
        if operation == "ListProjects":
            return response(request, json.dumps({"projects": names[::-1]}))
        assert operation == "BatchGetProjects"
        seen.append(params["names"])
        return response(
            request,
            json.dumps(
                {
                    "projects": [
                        {
                            "name": name,
                            "environment": {"privilegedMode": False},
                            "source": {"type": "NO_SOURCE"},
                        }
                        for name in params["names"]
                    ]
                }
            ),
        )

    client = session.client("codebuild", region_name=REGION)
    client.meta.events.register("before-send", reply)
    ctx, _ = context({("codebuild", REGION): client}, (REGION,))
    result = take_snapshot(
        tmp_path, ctx, collectors=[c for c in default_collectors() if PROJECTS in c.produces]
    )
    saved = _saved(tmp_path / "snapshots" / result.name, PROJECTS, REGION)
    assert seen == [names[:100], names[100:]]
    assert [row["name"] for row in saved["data"]] == names
