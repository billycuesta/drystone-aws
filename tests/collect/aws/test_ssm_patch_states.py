"""SSM patch-state collector: closed projection, batching, error handling and fact input."""

import json
from datetime import datetime
from types import SimpleNamespace

from drystone.collect.aws import default_collectors
from drystone.collect.aws.ssm_patch_states import PATCH_STATES, SsmPatchStatesCollector
from drystone.collect.base import CollectionContext
from drystone.core.evidence import CollectionStatus
from drystone.facts.images_and_patches import _patch_status
from drystone.mcp.review_focus import evidence_types
from tests.collect.aws.test_regional_collectors import ctx_with_clients
from tests.collect.conftest import FIXED_TIME, stubbed_client

REGION = "eu-west-1"
LISTING = "DescribeInstanceInformation"
FILTERS = [{"Key": "ResourceType", "Values": ["EC2Instance"]}]
ENDED = datetime(2026, 10, 7, 23, 0, 0, tzinfo=FIXED_TIME.tzinfo)


def instance(number):
    return f"i-{number:017x}"


def listing(ids, **kwargs):
    return {
        "InstanceInformationList": [{"InstanceId": value, "PingStatus": "Online"} for value in ids],
        **kwargs,
    }


def state(value, **counts):
    return {
        "InstanceId": value,
        "PatchGroup": "prod",
        "BaselineId": "pb-0123456789abcdef0",
        "OperationStartTime": ENDED,
        "OperationEndTime": ENDED,
        "Operation": "Scan",
        "SnapshotId": "7b1d0c6e-0000-4000-8000-000000000000",
        "OwnerInformation": "do-not-retain",
        "InstallOverrideList": "s3://secret-location",
        "CriticalNonCompliantCount": 4,
        **counts,
    }


def collect(session, clients_by_region, regions=(REGION,)):
    ctx = ctx_with_clients(clients_by_region, regions)
    return list(SsmPatchStatesCollector().collect(ctx))


def test_collector_is_declared_and_registered():
    assert SsmPatchStatesCollector.produces == {
        PATCH_STATES: ("ssm:DescribeInstanceInformation", "ssm:DescribeInstancePatchStates")
    }
    assert any(isinstance(c, SsmPatchStatesCollector) for c in default_collectors())
    assert PATCH_STATES in evidence_types()


def test_payload_keeps_fact_fields_and_drops_everything_else(session):
    client, stub = stubbed_client(session, "ssm", REGION)
    ids = [instance(1), instance(2)]
    stub.add_response("describe_instance_information", listing(ids), {"Filters": FILTERS})
    stub.add_response(
        "describe_instance_patch_states",
        {
            "InstancePatchStates": [
                state(ids[0], InstalledCount=10, MissingCount=3, FailedCount=1),
                state(ids[1], InstalledCount=7, MissingCount=0, AvailableSecurityUpdateCount=2),
            ]
        },
        {"InstanceIds": ids},
    )
    [result] = collect(session, {REGION: client})
    stub.assert_no_pending_responses()
    assert result.key == PATCH_STATES and result.region == REGION
    assert result.status is CollectionStatus.collected
    assert result.api_calls == (
        "ssm:DescribeInstanceInformation",
        "ssm:DescribeInstancePatchStates",
    )
    rows = result.data["InstancePatchStates"]
    assert [row["InstanceId"] for row in rows] == ids
    assert set(rows[0]) == {
        "InstanceId",
        "PatchGroup",
        "BaselineId",
        "OperationEndTime",
        "Operation",
        "InstalledCount",
        "MissingCount",
        "FailedCount",
    }
    assert rows[0]["OperationEndTime"] == "2026-10-07T23:00:00Z"
    assert rows[1]["AvailableSecurityUpdateCount"] == 2
    assert "do-not-retain" not in repr(result.data) and "secret-location" not in repr(result.data)


def test_instance_ids_are_batched_by_fifty(session):
    client, stub = stubbed_client(session, "ssm", REGION)
    ids = [instance(n) for n in range(1, 52)]
    stub.add_response("describe_instance_information", listing(ids), {"Filters": FILTERS})
    stub.add_response(
        "describe_instance_patch_states",
        {"InstancePatchStates": [state(v, MissingCount=1) for v in ids[:10]], "NextToken": "p2"},
        {"InstanceIds": ids[:50]},
    )
    stub.add_response(
        "describe_instance_patch_states",
        {"InstancePatchStates": [state(v, MissingCount=1) for v in ids[10:50]]},
        {"InstanceIds": ids[:50], "NextToken": "p2"},
    )
    stub.add_response(
        "describe_instance_patch_states",
        {"InstancePatchStates": [state(ids[50], FailedCount=2)]},
        {"InstanceIds": [ids[50]]},
    )
    [result] = collect(session, {REGION: client})
    stub.assert_no_pending_responses()
    assert result.status is CollectionStatus.collected
    assert [row["InstanceId"] for row in result.data["InstancePatchStates"]] == ids


def test_region_without_managed_instances_is_an_empty_collection(session):
    client, stub = stubbed_client(session, "ssm", REGION)
    stub.add_response("describe_instance_information", listing([]), {"Filters": FILTERS})
    [result] = collect(session, {REGION: client})
    stub.assert_no_pending_responses()
    assert result.status is CollectionStatus.collected
    assert dict(result.data) == {"InstancePatchStates": ()}


def test_listing_access_denied_is_classified_without_data(session):
    client, stub = stubbed_client(session, "ssm", REGION)
    stub.add_client_error(
        "describe_instance_information",
        service_error_code="AccessDeniedException",
        service_message="denied",
        http_status_code=403,
    )
    [result] = collect(session, {REGION: client})
    assert result.status is CollectionStatus.access_denied
    assert result.data is None and result.error_code == "AccessDeniedException"


def test_patch_read_access_denied_discards_partial_batches(session):
    client, stub = stubbed_client(session, "ssm", REGION)
    ids = [instance(n) for n in range(1, 52)]
    stub.add_response("describe_instance_information", listing(ids), {"Filters": FILTERS})
    stub.add_response(
        "describe_instance_patch_states",
        {"InstancePatchStates": [state(v) for v in ids[:50]]},
        {"InstanceIds": ids[:50]},
    )
    stub.add_client_error(
        "describe_instance_patch_states",
        service_error_code="AccessDeniedException",
        service_message="denied",
        http_status_code=403,
        expected_params={"InstanceIds": ids[50:]},
    )
    [result] = collect(session, {REGION: client})
    assert result.status is CollectionStatus.access_denied
    assert result.data is None


def test_state_for_an_instance_not_requested_is_rejected(session):
    client, stub = stubbed_client(session, "ssm", REGION)
    stub.add_response("describe_instance_information", listing([instance(1)]), {"Filters": FILTERS})
    stub.add_response(
        "describe_instance_patch_states",
        {"InstancePatchStates": [state(instance(2), MissingCount=1)]},
        {"InstanceIds": [instance(1)]},
    )
    [result] = collect(session, {REGION: client})
    assert result.status is CollectionStatus.error
    assert result.data is None and result.error_code == "MalformedNetworkListing"


def test_fact_reads_the_collector_payload_end_to_end(session):
    client, stub = stubbed_client(session, "ssm", REGION)
    ids = [instance(1), instance(2)]
    stub.add_response("describe_instance_information", listing(ids), {"Filters": FILTERS})
    stub.add_response(
        "describe_instance_patch_states",
        {
            "InstancePatchStates": [
                state(ids[0], MissingCount=3, FailedCount=1),
                state(ids[1], InstalledCount=5),
            ]
        },
        {"InstanceIds": ids},
    )
    [result] = collect(session, {REGION: client})
    source = SimpleNamespace(region=REGION, status=result.status, entry=result, snapshot="snapshot")
    patches = _patch_status(source, [], (), None)
    assert [(p.instance_id, p.counts) for p in patches] == [
        (ids[0], (("missing", 3), ("failed", 1))),
        (ids[1], (("installed", 5),)),
    ]


def test_raw_archive_keeps_only_the_closed_projection(tmp_path, session):
    from drystone.audit.integrity import verify_snapshot
    from drystone.project.snapshots import take_snapshot
    from tests.collect.aws.test_data_access_metadata import _archive
    from tests.collect.aws.test_public_storage import response

    ids = [instance(1), instance(2)]
    secret = "do-not-archive-patch-test"

    def epoch(value):
        return value.timestamp() if isinstance(value, datetime) else str(value)

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        if operation == "DescribeInstanceInformation":
            body = {"InstanceInformationList": [{"InstanceId": value} for value in ids]}
        else:
            body = {
                "InstancePatchStates": [
                    state(ids[0], MissingCount=3, OwnerInformation=secret),
                    state(ids[1], FailedCount=1, InstallOverrideList=secret),
                ]
            }
        return response(request, json.dumps(body, default=epoch))

    client = session.client("ssm", region_name=REGION)
    client.meta.events.register("before-send", reply)
    ctx = CollectionContext(
        session=SingleClient(client),
        account_id="123456789012",
        regions=(REGION,),
        clock=lambda: FIXED_TIME,
    )
    result = take_snapshot(tmp_path, ctx, collectors=[SsmPatchStatesCollector()])
    root = tmp_path / "snapshots" / result.name
    assert verify_snapshot(root).ok
    (raw,) = _archive(root, "ssm", "DescribeInstancePatchStates", REGION)
    text = json.dumps(raw)
    assert secret not in text and "SnapshotId" not in text
    assert raw["params"] == {}
    rows = raw["response"]["InstancePatchStates"]
    assert [row["InstanceId"] for row in rows] == ids
    assert all("OwnerInformation" not in row and "InstallOverrideList" not in row for row in rows)
    assert secret not in json.dumps(_archive(root, "ssm", "DescribeInstanceInformation", REGION))


class SingleClient:
    def __init__(self, client):
        self._client = client

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        return self._client
