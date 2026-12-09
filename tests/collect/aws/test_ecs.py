from botocore.stub import Stubber

from drystone.collect.aws import default_collectors, inventory_collectors
from drystone.collect.base import CollectionContext, run_collectors

KEY = "ecs/tasks"
DEFINITIONS = "ecs/task_definitions"
ACCOUNT = "123456789012"
REGION = "eu-west-1"
UNREADABLE_REGION = "eu-west-3"
PREFIX = f"arn:aws:ecs:{REGION}:{ACCOUNT}:"
CLUSTER = PREFIX + "cluster/current"
EMPTY = PREFIX + "cluster/empty"
DENIED = PREFIX + "cluster/denied"
DEFINITION = PREFIX + "task-definition/jobs:7"
OTHER_REVISION = PREFIX + "task-definition/jobs:8"
DENIED_REVISION = PREFIX + "task-definition/jobs:9"
PARTIAL_REVISION = PREFIX + "task-definition/jobs:10"
WRONG_SCOPE = DEFINITION.replace(REGION, "eu-west-2")
ROLE = f"arn:aws:iam::{ACCOUNT}:role/app"


def task_arn(number):
    return PREFIX + f"task/current/{number:032x}"


def test_confirmed_region_collection_paginates_batches_and_uses_observed_state(session):
    owners = [c for c in default_collectors() if KEY in c.produces]
    assert len(owners) == 1
    assert {
        action
        for collector in inventory_collectors()
        for actions in collector.produces.values()
        for action in actions
        if action.startswith("ecs:")
    } == {"ecs:ListClusters"}

    client = session.client("ecs", region_name=REGION)
    unreadable = session.client("ecs", region_name=UNREADABLE_REGION)
    arns = [task_arn(i) for i in range(103)]
    tasks = [
        {
            "clusterArn": CLUSTER,
            "taskArn": arn,
            "taskDefinitionArn": (
                PREFIX + "task-definition/stopped:1"
                if i % 3 == 2
                else {
                    1: DENIED_REVISION,
                    3: OTHER_REVISION,
                    4: PARTIAL_REVISION,
                    6: WRONG_SCOPE,
                }.get(i, DEFINITION)
            ),
            "overrides": {},
            "lastStatus": ("RUNNING", "PENDING", "STOPPED")[i % 3],
            "desiredStatus": "STOPPED" if i >= 100 else "RUNNING",
        }
        for i, arn in enumerate(arns)
    ]
    with Stubber(client) as stub, Stubber(unreadable) as blocked:
        blocked.add_client_error(
            "list_clusters",
            service_error_code="AccessDeniedException",
            http_status_code=403,
            expected_params={},
        )
        stub.add_response("list_clusters", {"clusterArns": [CLUSTER], "nextToken": "page"}, {})
        stub.add_response("list_clusters", {"clusterArns": [EMPTY, DENIED]}, {"nextToken": "page"})
        stub.add_response(
            "describe_clusters",
            {
                "clusters": [{"clusterArn": CLUSTER}, {"clusterArn": EMPTY}],
                "failures": [{"arn": DENIED, "reason": "ACCESS_DENIED"}],
            },
            {"clusters": [CLUSTER, EMPTY, DENIED]},
        )
        stub.add_response(
            "list_tasks",
            {"taskArns": arns[:80], "nextToken": "tasks-page"},
            {"cluster": CLUSTER, "desiredStatus": "RUNNING"},
        )
        stub.add_response(
            "list_tasks",
            {"taskArns": arns[79:100]},
            {"cluster": CLUSTER, "desiredStatus": "RUNNING", "nextToken": "tasks-page"},
        )
        stub.add_response(
            "list_tasks", {"taskArns": arns[100:]}, {"cluster": CLUSTER, "desiredStatus": "STOPPED"}
        )
        stub.add_response(
            "describe_tasks", {"tasks": tasks[:100]}, {"cluster": CLUSTER, "tasks": arns[:100]}
        )
        stub.add_response(
            "describe_tasks",
            {"tasks": [tasks[100]], "failures": [{"arn": arns[101], "reason": "MISSING"}]},
            {"cluster": CLUSTER, "tasks": arns[100:]},
        )
        for desired in ("RUNNING", "STOPPED"):
            stub.add_response(
                "list_tasks", {"taskArns": []}, {"cluster": EMPTY, "desiredStatus": desired}
            )
        for desired in ("RUNNING", "STOPPED"):
            stub.add_client_error(
                "list_tasks",
                service_error_code="AccessDeniedException",
                http_status_code=403,
                expected_params={"cluster": DENIED, "desiredStatus": desired},
            )

        stub.add_response(
            "describe_task_definition",
            {
                "taskDefinition": {
                    "taskDefinitionArn": DEFINITION,
                    "containerDefinitions": [{"name": "app"}],
                }
            },
            {"taskDefinition": DEFINITION},
        )
        stub.add_client_error(
            "describe_task_definition",
            service_error_code="AccessDeniedException",
            http_status_code=403,
            expected_params={"taskDefinition": DENIED_REVISION},
        )
        stub.add_response(
            "describe_task_definition",
            {"taskDefinition": {"taskDefinitionArn": DEFINITION}},
            {"taskDefinition": OTHER_REVISION},
        )
        stub.add_response(
            "describe_task_definition",
            {"taskDefinition": {"taskDefinitionArn": PARTIAL_REVISION, "taskRoleArn": ROLE}},
            {"taskDefinition": PARTIAL_REVISION},
        )

        class OnlyConfirmed:
            def client(self, *, service_name, region_name, **kwargs):
                assert service_name == "ecs"
                return {REGION: client, UNREADABLE_REGION: unreadable}[region_name]

        entries = {
            (item.key, item.region): item
            for item in run_collectors(
                CollectionContext(OnlyConfirmed(), ACCOUNT, regions=(UNREADABLE_REGION, REGION)),
                owners,
            ).entries
        }
        stub.assert_no_pending_responses()
        blocked.assert_no_pending_responses()
    assert entries[KEY, UNREADABLE_REGION].status == "access_denied"
    assert entries[DEFINITIONS, UNREADABLE_REGION].status == "access_denied"
    entry = entries[KEY, REGION]
    definitions = entries[DEFINITIONS, REGION]
    assert definitions.api_calls[-1] == "ecs:DescribeTaskDefinition"
    assert {r["requestedArn"]: r["status"] for r in definitions.data["definitions"]} == {
        DEFINITION: "collected",
        DENIED_REVISION: "access_denied",
        OTHER_REVISION: "revision_mismatch",
        PARTIAL_REVISION: "partial",
    }
    assert entry.key == KEY and entry.region == REGION
    assert entry.data["cluster_listing"] == "collected"
    current, empty, denied = entry.data["clusters"]
    assert current["task_detail"] == "partial"
    assert current["task_gaps"] == (
        {"taskArn": arns[6], "status": "partial"},
        {"taskArn": arns[101], "status": "error"},
        {"taskArn": arns[102], "status": "error"},
    )
    assert [(row["taskArn"], row["lastStatus"]) for row in current["tasks"]] == [
        (row["taskArn"], row["lastStatus"]) for row in tasks[:101] if row["lastStatus"] != "STOPPED"
    ]
    assert current["tasks"][-1]["taskDefinitionArn"] == DEFINITION
    assert (
        next(row for row in current["tasks"] if row["taskArn"] == arns[6])["taskDefinitionArn"]
        is None
    )
    assert empty["task_listing"] == empty["task_detail"] == "collected" and not empty["tasks"]
    assert denied["cluster_description"] == denied["task_listing"] == "access_denied"
