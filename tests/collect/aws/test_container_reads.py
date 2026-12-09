"""Container settings are collected via botocore and kept in closed raw archives."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
from botocore.config import Config

from drystone.collect.aws import default_collectors
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_ecs import CLUSTER, DEFINITION, REGION, task_arn
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response

EKS = "eks/clusters"
DEFINITIONS = "ecs/task_definitions"
UNRELATED = "must-not-be-persisted"


@pytest.mark.parametrize(
    "mode", ["ok", "empty", "failed", "invalid", "bad_token", "repeat_token", "describe_failed"]
)
def test_eks_archives_only_cluster_version_and_control_plane_logs(tmp_path, session, mode):
    seen = []

    def reply(request, **_):
        url = urlsplit(request.url)
        query = parse_qs(url.query)
        seen.append((url.path, query))
        status = 200
        if url.path == "/clusters":
            if not query:
                payload = (
                    {"clusters": []}
                    if mode == "empty"
                    else {"clusters": ["first"], "nextToken": "second-page"}
                )
            else:
                assert query == {"nextToken": ["second-page"]}
                payload = {"clusters": ["second"]}
                if mode == "failed":
                    status, payload = 403, {"__type": "AccessDeniedException", "message": UNRELATED}
                if mode == "invalid":
                    payload = {"clusters": [1]}
                if mode == "bad_token":
                    payload["nextToken"] = []
                if mode == "repeat_token":
                    payload["nextToken"] = "second-page"
        elif url.path == "/clusters/first":
            payload = {
                "cluster": {
                    "name": "first",
                    "version": "1.31",
                    "logging": {
                        "clusterLogging": [
                            {"types": ["audit", "api"], "enabled": True},
                            {
                                "types": ["authenticator", "controllerManager", "scheduler"],
                                "enabled": False,
                            },
                        ]
                    },
                    "endpoint": UNRELATED,
                    "certificateAuthority": {"data": UNRELATED},
                    "tags": {"private": UNRELATED},
                }
            }
        else:
            assert url.path == "/clusters/second"
            payload = {
                "cluster": {
                    "name": "second",
                    "version": [],
                    "logging": {"clusterLogging": [{"types": ["api", "audit"], "enabled": False}]},
                }
            }
            if mode == "describe_failed":
                status, payload = 403, {"__type": "AccessDeniedException", "message": UNRELATED}
        return response(request, json.dumps(payload), status)

    client = session.client("eks", region_name=REGION, config=Config(retries={"max_attempts": 0}))
    client.meta.events.register("before-send", reply)
    ctx, _ = context({("eks", REGION): client}, (REGION,))
    owners = [c for c in default_collectors() if EKS in c.produces]
    assert len(owners) == 1, "missing EKS cluster settings collector"
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    saved = _saved(root, EKS, REGION)
    lists = _archive(root, "eks", "ListClusters", REGION)
    details = _archive(root, "eks", "DescribeCluster", REGION)
    assert UNRELATED not in json.dumps([saved, lists, details])
    assert "second-page" not in json.dumps([saved, lists, details])
    if mode == "empty":
        assert saved["status"] == "collected" and saved["data"] == []
        assert seen == [("/clusters", {})]
    elif mode != "ok":
        assert saved["status"] in {"error", "access_denied"} and saved["data"] is None
        if mode != "describe_failed":
            assert not details and [path for path, _ in seen] == ["/clusters", "/clusters"]
    else:
        assert seen == [
            ("/clusters", {}),
            ("/clusters", {"nextToken": ["second-page"]}),
            ("/clusters/first", {}),
            ("/clusters/second", {}),
        ]
        expected = [
            {"name": "first", "version": "1.31", "enabledLogTypes": ["api", "audit"]},
            {"name": "second", "enabledLogTypes": []},
        ]
        assert saved["status"] == "collected" and saved["data"] == expected
        assert [row["response"] for row in details] == [{"cluster": row} for row in expected]
        assert saved["api_calls"] == ["eks:ListClusters", "eks:DescribeCluster"]


@pytest.mark.parametrize("invalid_fields", [False, True])
def test_ecs_extends_existing_definition_read_without_retaining_other_fields(
    tmp_path, session, invalid_fields
):
    task = task_arn(1)
    seen = []

    def reply(request, **_):
        operation = request.headers["X-Amz-Target"].decode().split(".")[-1]
        params = json.loads(request.body)
        seen.append(operation)
        if operation == "ListClusters":
            payload = {"clusterArns": [CLUSTER]}
        elif operation == "DescribeClusters":
            payload = {"clusters": [{"clusterArn": CLUSTER}]}
        elif operation == "ListTasks":
            payload = {"taskArns": [task] if params["desiredStatus"] == "RUNNING" else []}
        elif operation == "DescribeTasks":
            payload = {
                "tasks": [
                    {
                        "taskArn": task,
                        "clusterArn": CLUSTER,
                        "lastStatus": "RUNNING",
                        "taskDefinitionArn": DEFINITION,
                        "overrides": {},
                    }
                ]
            }
        else:
            assert operation == "DescribeTaskDefinition" and params == {
                "taskDefinition": DEFINITION
            }
            payload = {
                "taskDefinition": {
                    "taskDefinitionArn": DEFINITION,
                    "networkMode": "host",
                    "pidMode": "host",
                    "ipcMode": {"invalid": UNRELATED} if invalid_fields else "host",
                    "containerDefinitions": [
                        {
                            "name": UNRELATED,
                            "image": "registry.example/app:1",
                            "privileged": True,
                            "command": [UNRELATED],
                        },
                        {
                            "name": "other",
                            "image": "registry.example/sidecar:2",
                            "privileged": False,
                        },
                        *(
                            [{"name": "broken", "image": [], "privileged": "true"}]
                            if invalid_fields
                            else []
                        ),
                    ],
                }
            }
        return response(request, json.dumps(payload))

    client = session.client("ecs", region_name=REGION)
    client.meta.events.register("before-send", reply)
    ctx, _ = context({("ecs", REGION): client}, (REGION,))
    result = take_snapshot(
        tmp_path, ctx, collectors=[c for c in default_collectors() if DEFINITIONS in c.produces]
    )
    root = tmp_path / "snapshots" / result.name
    saved = _saved(root, DEFINITIONS, REGION)
    (raw,) = _archive(root, "ecs", "DescribeTaskDefinition", REGION)
    assert seen == [
        "ListClusters",
        "DescribeClusters",
        "ListTasks",
        "ListTasks",
        "DescribeTasks",
        "DescribeTaskDefinition",
    ]
    assert UNRELATED not in json.dumps([saved, raw])
    assert (
        saved["data"]["definitions"][0]["definition"]
        == raw["response"]["taskDefinition"]
        == {
            "taskDefinitionArn": DEFINITION,
            "roleFieldsComplete": True,
            "networkMode": "host",
            "pidMode": "host",
            "containerDefinitions": [
                {"image": "registry.example/app:1", "privileged": True},
                {"image": "registry.example/sidecar:2", "privileged": False},
                *([{}] if invalid_fields else []),
            ],
            "securityFieldsComplete": not invalid_fields,
            **({} if invalid_fields else {"ipcMode": "host"}),
        }
    )
