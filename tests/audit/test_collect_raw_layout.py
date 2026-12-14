"""Project snapshots retain raw API records, indexes, and their custody hashes."""

import gzip
import json

import boto3
import pytest
from botocore.stub import Stubber

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext, Collector
from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_s3_destinations import (
    ACCOUNT,
    EAST,
    KEY,
    LOCATION_CASES,
    LOCATION_SENTINEL,
    FixedSession,
    clients,
    collectors,
    describe,
    params,
    xml_destination,
)


class AliasCollector(Collector):
    service = "iam"
    produces = {"iam/account_aliases": ("iam:ListAccountAliases",)}
    scope = "global"

    def collect(self, ctx: CollectionContext):
        now = ctx.clock()
        ctx.raw_recorder.capture(
            service="iam",
            operation="ListAccountAliases",
            region="global",
            client_region="us-east-1",
            endpoint_url="https://iam.amazonaws.com",
            params={},
            started_at=now,
            finished_at=now,
            http_status=200,
            response_metadata={},
            response={"AccountAliases": ["corp"]},
            error=None,
        )
        yield EvidenceEntry(
            key="iam/account_aliases",
            region="global",
            status=CollectionStatus.collected,
            data=["corp"],
            api_calls=("iam:ListAccountAliases",),
            collected_at=now,
        )


def _collect(tmp_path, monkeypatch=None):
    context = CollectionContext(session=object(), account_id="123456789012", regions=("eu-west-1",))
    name, _ = take_snapshot(tmp_path, context, collectors=(AliasCollector(),))
    return tmp_path / "snapshots" / name


def test_collection_with_api_calls_saves_raw_index_and_verifying_hashes(tmp_path):
    output = _collect(tmp_path)
    record = next((output / "raw" / "iam" / "ListAccountAliases").glob("*.json.gz"))
    index = json.loads((output / "raw" / "index.json").read_text())
    with gzip.open(record, "rt") as stream:
        raw = json.load(stream)

    assert index[0]["path"] == record.relative_to(output).as_posix()
    assert raw["response"]["AccountAliases"] == ["corp"]
    assert raw["collector"] == "iam"
    report = verify_snapshot(output)
    assert report.ok
    assert report.categories["raw"].ok
    hashes = json.loads((output / "hashes.json").read_text())
    assert hashes["root"] == report.root
    assert index[0]["path"] in hashes["files"]


def test_no_staging_directory_is_left_next_to_project_snapshots(tmp_path):
    output = _collect(tmp_path)

    assert sorted(path.name for path in tmp_path.iterdir()) == ["logbook.jsonl", "snapshots"]
    assert list((tmp_path / "snapshots").iterdir()) == [output]


def test_full_snapshot_saves_only_minimal_ecs_evidence(tmp_path):
    region = "eu-west-1"
    account = "123456789012"
    prefix = f"arn:aws:ecs:{region}:{account}:"
    cluster = prefix + "cluster/jobs"
    task, missing = (prefix + f"task/jobs/{i:032x}" for i in (1, 2))
    revision, partial, denied_revision = (prefix + f"task-definition/jobs:{i}" for i in (7, 8, 9))
    second, third = (prefix + f"task/jobs/{i:032x}" for i in (3, 4))
    role = f"arn:aws:iam::{account}:role/app"
    execution = f"arn:aws:iam::{account}:role/platform"
    request = "8409c871-9c2f-44a8-b4ff-62e0600983da"
    marker = "UNRELATED_VALUE_SENTINEL"
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client("ecs", region_name=region)
    with Stubber(client) as stub:
        stub.add_response("list_clusters", {"clusterArns": [cluster], "nextToken": marker}, {})
        stub.add_response("list_clusters", {"clusterArns": []}, {"nextToken": marker})
        stub.add_response(
            "describe_clusters",
            {
                "clusters": [
                    {
                        "clusterArn": cluster,
                        "configuration": {"executeCommandConfiguration": {"kmsKeyId": marker}},
                    }
                ]
            },
            {"clusters": [cluster]},
        )
        stub.add_response(
            "list_tasks",
            {"taskArns": [task, missing, second, third]},
            {"cluster": cluster, "desiredStatus": "RUNNING"},
        )
        stub.add_client_error(
            "list_tasks",
            service_error_code="AccessDeniedException",
            service_message=marker,
            http_status_code=403,
            expected_params={"cluster": cluster, "desiredStatus": "STOPPED"},
            response_meta={"RequestId": request, "HTTPHeaders": {"unrelated": marker}},
        )
        stub.add_response(
            "describe_tasks",
            {
                "tasks": [
                    {
                        "taskArn": task,
                        "clusterArn": cluster,
                        "lastStatus": "PENDING",
                        "taskDefinitionArn": revision,
                        "group": marker,
                        "containers": [{"name": marker}],
                        "overrides": {
                            "taskRoleArn": role,
                            "executionRoleArn": execution,
                            "containerOverrides": [
                                {
                                    "command": [marker],
                                    "environment": [{"name": "ORDINARY_NAME", "value": marker}],
                                }
                            ],
                        },
                    },
                    *(
                        {
                            "taskArn": arn,
                            "clusterArn": cluster,
                            "lastStatus": "RUNNING",
                            "taskDefinitionArn": ref,
                            "overrides": {},
                        }
                        for arn, ref in ((second, partial), (third, denied_revision))
                    ),
                ],
                "failures": [{"arn": missing, "reason": "MISSING", "detail": marker}],
            },
            {"cluster": cluster, "tasks": [task, missing, second, third]},
        )
        stub.add_response(
            "describe_task_definition",
            {
                "taskDefinition": {
                    "taskDefinitionArn": revision,
                    "taskRoleArn": role,
                    "executionRoleArn": execution,
                    "containerDefinitions": [
                        {
                            "name": marker,
                            "image": "registry.example/app:1",
                            "command": [marker],
                            "environment": [{"name": "ORDINARY_NAME", "value": marker}],
                            "entryPoint": [marker],
                        }
                    ],
                },
                "tags": [{"key": marker, "value": marker}],
                "ResponseMetadata": {"RequestId": request},
            },
            {"taskDefinition": revision},
        )
        stub.add_response(
            "describe_task_definition",
            {
                "taskDefinition": {
                    "taskDefinitionArn": partial,
                    "executionRoleArn": marker,
                    "containerDefinitions": [],
                    "family": marker,
                }
            },
            {"taskDefinition": partial},
        )
        stub.add_client_error(
            "describe_task_definition",
            service_error_code="AccessDeniedException",
            service_message=marker,
            http_status_code=403,
            expected_params={"taskDefinition": denied_revision},
        )

        class FixedSession:
            def client(self, **kwargs):
                assert kwargs["service_name"] == "ecs"
                return client

        ctx = CollectionContext(FixedSession(), account, regions=(region,))
        result = take_snapshot(
            tmp_path, ctx, collectors=[c for c in default_collectors() if c.service == "ecs"]
        )
        stub.assert_no_pending_responses()

    output = tmp_path / "snapshots" / result.name
    saved = json.loads((output / f"evidence/ecs/tasks/{region}.json").read_text())
    observed = {
        "taskArn": task,
        "clusterArn": cluster,
        "lastStatus": "PENDING",
        "taskDefinitionArn": revision,
        "overrides": {"taskRoleArn": role, "executionRoleArn": execution},
    }
    assert saved["data"]["clusters"][0]["tasks"][0] == observed
    assert len(saved["data"]["clusters"][0]["tasks"]) == 3
    definition_file = output / f"evidence/ecs/task_definitions/{region}.json"
    definitions = json.loads(definition_file.read_text())["data"]["definitions"]
    assert [r["status"] for r in definitions] == ["collected", "partial", "access_denied"]
    expected_definition = {
        "taskDefinitionArn": revision,
        "taskRoleArn": role,
        "executionRoleArn": execution,
        "roleFieldsComplete": True,
        "containerDefinitions": [{"image": "registry.example/app:1"}],
        "securityFieldsComplete": True,
    }
    assert definitions[0]["definition"] == expected_definition
    assert saved["data"]["clusters"][0]["task_listing"] == "partial"
    records = []
    for path in sorted((output / "raw" / "ecs").rglob("*.json.gz")):
        with gzip.open(path, "rt") as stream:
            records.append(json.load(stream))
    assert len(records) == 9
    full_definition, partial_definition, failed_definition = (
        r for r in records if r["operation"] == "DescribeTaskDefinition"
    )
    assert full_definition["params"] == {"taskDefinition": revision}
    assert full_definition["status"] == "success"
    assert full_definition["response"] == {"taskDefinition": expected_definition}
    assert full_definition["response_metadata"]["RequestId"] == request
    assert partial_definition["status"] == "partial"
    assert partial_definition["response"]["taskDefinition"]["executionRoleArn"] is None
    assert failed_definition["error"] == {"code": "AccessDeniedException"}
    assert failed_definition["response"] == {} and failed_definition["status"] == "error"
    (detail,) = [r for r in records if r["operation"] == "DescribeTasks"]
    assert detail["status"] == "partial"
    assert detail["response"] == {
        "tasks": saved["data"]["clusters"][0]["tasks"],
        "failures": [{"arn": missing, "reason": "MISSING"}],
    }
    assert detail["collector"] == "ecs" and detail["region"] == region
    assert detail["started_at"] <= detail["finished_at"]
    (denied,) = [r for r in records if r["operation"] == "ListTasks" and r["status"] == "error"]
    assert denied["error"] == {"code": "AccessDeniedException"}
    assert denied["response_metadata"]["RequestId"] == request and denied["http_status"] == 403
    assert {r["status"] for r in records} == {"success", "partial", "error"}
    for path in tmp_path.rglob("*"):
        if path.is_file():
            persisted = path.read_bytes()
            if path.suffix == ".gz":
                persisted = gzip.decompress(persisted)
            assert marker.encode() not in persisted, path
    assert all(
        word not in json.dumps(records)
        for word in (
            "containerOverrides",
            "ORDINARY_NAME",
            "command",
            "kmsKeyId",
            "HTTPHeaders",
            "nextToken",
        )
    )
    assert verify_snapshot(output).ok


@pytest.mark.parametrize(("location", "region"), LOCATION_CASES)
def test_destination_snapshot_keeps_location_from_s3_xml(tmp_path, location, region):
    with xml_destination(location, region) as (ctx, _):
        result = take_snapshot(tmp_path, ctx, collectors=collectors())

    output = tmp_path / "snapshots" / result.name
    (bucket,) = json.loads((output / "evidence" / KEY / "global.json").read_text())["data"]
    assert bucket["region"] == region
    assert bucket["location"] == {"status": "readable"}

    index = json.loads((output / "raw/index.json").read_text())
    s3_index = [entry for entry in index if entry["service"] == "s3"]
    (location_entry,) = [entry for entry in s3_index if entry["operation"] == "GetBucketLocation"]
    (path,) = (output / "raw/s3/GetBucketLocation").glob("*.json.gz")
    assert path == output / location_entry["path"]
    raw = json.loads(gzip.decompress(path.read_bytes()))
    assert (raw["response"], raw["coverage"], raw["status"]) == (
        {"LocationConstraint": bucket["region"]},
        "readable",
        "success",
    )
    assert raw["params"] == params(bucket["bucket"])
    assert raw["response_metadata"] == {}
    assert location_entry["status"] == "success"
    destinations = [
        entry
        for entry in s3_index
        if entry != location_entry and entry["operation"] != "ListBuckets"
    ]
    assert {entry["region"] for entry in destinations} == {region}
    for path in output.rglob("*"):
        if path.is_file():
            persisted = path.read_bytes()
            if path.suffix == ".gz":
                persisted = gzip.decompress(persisted)
            assert LOCATION_SENTINEL.encode() not in persisted, path
    assert verify_snapshot(output).ok


def test_destination_snapshot_minimizes_normalized_and_decoded_raw_records(tmp_path):
    aws = clients()
    marker = "UNRELATED_S3_SENTINEL"
    bucket = "archive"
    document = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    metadata = {"HTTPHeaders": {"unrelated": marker}}
    injected = []

    def future_fields(parsed, **kwargs):
        # Stubber validates modeled fields; inject unmodeled members before the recorder sees them.
        parsed["Unrelated"] = marker
        parsed["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]["Unrelated"] = marker
        injected.append(True)

    aws["s3", EAST].meta.events.register_first(
        "after-call.s3.GetObjectLockConfiguration", future_fields
    )
    with Stubber(aws["cloudtrail", EAST]) as trail, Stubber(aws["s3", EAST]) as s3:
        describe(trail, [bucket, "malformed"])
        # The trail collector's account listing, which this test's destinations belong to.
        s3.add_response("list_buckets", {"Buckets": [{"Name": bucket}, {"Name": "malformed"}]}, {})
        s3.add_response(
            "get_bucket_location",
            {"LocationConstraint": "", "ResponseMetadata": metadata},
            params(bucket),
        )
        s3.add_response("get_bucket_policy", {"Policy": json.dumps(document)}, params(bucket))
        s3.add_client_error(
            "get_bucket_versioning",
            service_error_code="AccessDenied",
            service_message=marker,
            http_status_code=403,
            expected_params=params(bucket),
            response_meta=metadata,
        )
        s3.add_response(
            "get_object_lock_configuration",
            {
                "ObjectLockConfiguration": {
                    "ObjectLockEnabled": "Enabled",
                    "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 90}},
                },
                "ResponseMetadata": metadata,
            },
            params(bucket),
        )
        s3.add_response("get_bucket_location", {"LocationConstraint": ""}, params("malformed"))
        s3.add_response("get_bucket_policy", {"Policy": marker}, params("malformed"))
        s3.add_response("get_bucket_versioning", {"Status": marker}, params("malformed"))
        s3.add_response(
            "get_object_lock_configuration",
            {
                "ObjectLockConfiguration": {
                    "ObjectLockEnabled": "Enabled",
                    "Rule": {"DefaultRetention": {"Mode": marker}},
                }
            },
            params("malformed"),
        )
        ctx = CollectionContext(FixedSession(aws), ACCOUNT, regions=(EAST,))
        result = take_snapshot(tmp_path, ctx, collectors=collectors())
        trail.assert_no_pending_responses()
        s3.assert_no_pending_responses()
    assert len(injected) == 2

    output = tmp_path / "snapshots" / result.name
    saved = json.loads((output / "evidence" / KEY / "global.json").read_text())
    archive, malformed = saved["data"]
    assert archive["bucket"] == bucket
    assert archive["policy"] == {"status": "readable", "Policy": document}
    assert archive["object_lock"] == {
        "status": "readable",
        "ObjectLockConfiguration": {
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 90}},
        },
    }
    assert archive["versioning"] == {"status": "denied"}
    assert all(
        malformed[read] == {"status": "malformed"}
        for read in ("policy", "versioning", "object_lock")
    )
    records = [
        json.loads(gzip.decompress(path.read_bytes()))
        for path in (output / "raw/s3").rglob("*.json.gz")
    ]
    # The account listing is the trail collector's own read, excluded by operation only.
    records = [record for record in records if record["operation"] != "ListBuckets"]
    assert len(records) == 8
    local = {
        record["operation"]: record for record in records if record["params"] == params(bucket)
    }
    assert local["GetBucketPolicy"]["response"] == {"Policy": document}
    assert local["GetBucketVersioning"]["error"] == {"code": "AccessDenied"}
    assert local["GetBucketLocation"]["response"] == {"LocationConstraint": EAST}
    assert local["GetObjectLockConfiguration"]["response"] == {
        "ObjectLockConfiguration": archive["object_lock"]["ObjectLockConfiguration"]
    }
    for path in output.rglob("*"):
        if path.is_file():
            persisted = path.read_bytes()
            if path.suffix == ".gz":
                persisted = gzip.decompress(persisted)
            assert marker.encode() not in persisted, path
    assert verify_snapshot(output).ok


@pytest.mark.parametrize("mode", ["enabled", "disabled", "failed_page", "invalid_page"])
def test_inspector_coverage_snapshot_pages_without_retaining_resources(tmp_path, mode):
    from botocore.awsrequest import AWSResponse

    from tests.collect.aws.test_s3_destinations import Body

    key = "inspector2/coverage"
    marker = "inspector-resource-must-not-be-archived"
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    client = session.client("inspector2", region_name=EAST)
    calls = []

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        params = json.loads(request.body)
        calls.append((operation, params))
        status = 200
        if operation == "BatchGetAccountStatus":
            response = {
                "accounts": [
                    {
                        "accountId": ACCOUNT,
                        "state": {"status": "DISABLED" if mode == "disabled" else "ENABLED"},
                        "resourceState": {"lambdaCode": {"status": "DISABLED"}},
                    }
                ]
            }
        elif operation == "ListFindings":
            assert mode != "disabled"
            response = {"findings": []}
        else:
            assert operation == "ListCoverage" and mode != "disabled"
            if mode == "failed_page" and params.get("nextToken") == "page-two":
                status, response = 403, {"__type": "AccessDeniedException", "message": marker}
            elif mode == "invalid_page" and params.get("nextToken") == "page-two":
                response = {"coveredResources": [{"resourceType": marker, "scanType": 42}]}
            else:
                response = {
                    "coveredResources": [
                        {
                            "accountId": ACCOUNT,
                            "resourceId": f"{marker}-{len(calls)}",
                            "resourceType": "AWS_ECR_CONTAINER_IMAGE",
                            "scanType": "PACKAGE",
                            "scanStatus": {
                                "statusCode": "INACTIVE",
                                "reason": "SCAN_ELIGIBILITY_EXPIRED",
                            },
                            "resourceMetadata": {"ecrImage": {"tags": [marker]}},
                        }
                    ]
                }
                if "nextToken" not in params:
                    response["nextToken"] = "page-two"
        return AWSResponse(request.url, status, {}, Body(json.dumps(response).encode()))

    client.meta.events.register("before-send", reply)
    owners = [collector for collector in default_collectors() if key in collector.produces]
    assert len(owners) == 1
    context = CollectionContext(
        FixedSession({("inspector2", EAST): client}), ACCOUNT, regions=(EAST,)
    )
    result = take_snapshot(tmp_path, context, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    saved = json.loads((root / "evidence" / key / f"{EAST}.json").read_text())
    if mode == "disabled":
        assert [operation for operation, _ in calls] == ["BatchGetAccountStatus"]
        assert saved["status"] == "collected"
        assert saved["data"] == {"rows": [], "code_scanning_status": "DISABLED"}
        assert saved["api_calls"] == ["inspector2:BatchGetAccountStatus"]
    else:
        assert [operation for operation, _ in calls] == [
            "BatchGetAccountStatus",
            "ListCoverage",
            "ListCoverage",
            "ListFindings",
        ]
        assert calls[1][1] == {
            "filterCriteria": {"accountId": [{"comparison": "EQUALS", "value": ACCOUNT}]}
        }
        assert calls[2][1]["nextToken"] == "page-two"
        if mode in {"failed_page", "invalid_page"}:
            assert saved["status"] == "error" and saved["data"] is None
        else:
            assert saved["status"] == "collected"
            assert saved["data"] == {
                "code_scanning_status": "DISABLED",
                "rows": [
                    {
                        "resource_type": "AWS_ECR_CONTAINER_IMAGE",
                        "scan_type": "PACKAGE",
                        "scan_status_code": "INACTIVE",
                        "scan_status_reason": "SCAN_ELIGIBILITY_EXPIRED",
                        "count": 2,
                    }
                ],
            }
        records = [
            json.loads(gzip.decompress(path.read_bytes()))
            for path in (root / "raw/inspector2/ListCoverage").rglob("*.json.gz")
        ]
        assert len(records) == 2
        assert all(record["params"] == {} for record in records)
    for path in root.rglob("*.json.gz"):
        assert marker.encode() not in gzip.decompress(path.read_bytes()), path
    assert marker not in json.dumps(saved)
    assert verify_snapshot(root).ok


def test_bucket_settings_raw_layout_preserves_only_verified_absence_and_selectors(tmp_path):
    from tests.collect.aws.test_store_settings import MARKER, bucket_listing, capture, step

    bucket = params("archive")

    def absent(operation, code):
        xml = f"<Error><Code>{code}</Code><Message>{MARKER}</Message></Error>"
        return step(operation, xml, status=404, **bucket)

    steps = [
        step("ListBuckets", bucket_listing("archive"), **{"max-buckets": "1000"}),
        step("GetBucketLocation", "<LocationConstraint/>", **bucket),
        absent("GetBucketEncryption", "ServerSideEncryptionConfigurationNotFoundError"),
        step("GetBucketVersioning", "<VersioningConfiguration/>", **bucket),
        absent("GetObjectLockConfiguration", "ObjectLockConfigurationNotFoundError"),
        absent("GetBucketLifecycleConfiguration", "NoSuchLifecycleConfiguration"),
        absent("GetBucketTagging", "NoSuchTagSet"),
    ]
    root, raw = capture(tmp_path, "s3", steps)
    assert [record["operation"] for record in raw] == [
        "ListBuckets",
        "GetBucketLocation",
        "GetBucketEncryption",
        "GetBucketVersioning",
        "GetObjectLockConfiguration",
        "GetBucketLifecycleConfiguration",
        "GetBucketTagging",
    ]
    assert [record["params"] for record in raw] == [{}, *[bucket] * 6]
    assert [record["response"] for record in raw] == [
        {"Buckets": [{"Name": "archive"}]},
        {"LocationConstraint": EAST},
        {"Encryption": []},
        {"Versioning": {"Configured": False}},
        {"ObjectLock": {"Enabled": False}},
        {"Lifecycle": []},
        {"Tags": []},
    ]
    saved = json.loads((root / "evidence/s3/bucket_settings/global.json").read_text())
    assert saved["status"] == "collected"
    assert saved["data"] == [
        {
            "Bucket": "archive",
            "Region": EAST,
            **{key: value for record in raw[2:] for key, value in record["response"].items()},
        },
    ]


def test_backup_store_settings_raw_layout_pins_all_pages_and_plan_details(tmp_path):
    from tests.collect.aws.test_store_settings_part_2 import (
        PLAN,
        PLANS,
        REGION,
        VERSION,
        backup_responses,
        capture_storage,
    )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    root, calls = capture_storage(
        tmp_path, session, {PLANS}, {("backup", REGION): backup_responses}
    )
    expected = [
        "ListBackupPlans",
        "ListBackupPlans",
        "GetBackupPlan",
        "ListBackupVaults",
        "ListBackupVaults",
        "ListProtectedResources",
        "ListProtectedResources",
    ]
    assert [op for _, _, op, _, _ in calls] == expected
    index = json.loads((root / "raw/index.json").read_text())
    assert [row["operation"] for row in index] == expected
    assert [row["path"] for row in index] == [
        f"raw/backup/{op}/{REGION}-{expected[: n + 1].count(op):04d}.json.gz"
        for n, op in enumerate(expected)
    ]
    records = [json.loads(gzip.decompress((root / row["path"]).read_bytes())) for row in index]
    assert [record["params"] for record in records] == [
        {},
        {},
        {"BackupPlanId": PLAN, "VersionId": VERSION},
        {},
        {},
        {},
        {},
    ]
    assert all(record["response_metadata"] == {} for record in records)


def test_kms_aliases_raw_layout_saves_each_page_without_opaque_fields(tmp_path):
    from tests.collect.aws.test_kms_aliases import ALIAS, KEY_ID, MARKER, UNBOUND, capture

    session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test")
    root, _, saved = capture(tmp_path, session, "ok")
    index = json.loads((root / "raw/index.json").read_text())
    assert [row["path"] for row in index] == [
        f"raw/kms/ListAliases/{EAST}-0001.json.gz",
        f"raw/kms/ListAliases/{EAST}-0002.json.gz",
    ]
    raw = [json.loads(gzip.decompress((root / row["path"]).read_bytes())) for row in index]
    assert [record["operation"] for record in raw] == ["ListAliases", "ListAliases"]
    assert [record["params"] for record in raw] == [{}, {}]
    assert [record["response"] for record in raw] == [
        {"Aliases": [{"AliasName": ALIAS, "TargetKeyId": KEY_ID}]},
        {"Aliases": [{"AliasName": UNBOUND}]},
    ]
    assert MARKER not in json.dumps([raw, saved])
    assert verify_snapshot(root).ok


@pytest.mark.parametrize("case", [0, 3, 7], ids=["lambda", "ecs", "ssm"])
def test_credential_archive_keeps_projected_markers_in_actual_call_order(tmp_path, case):
    from tests.collect.aws.test_credential_markers import CASES, snapshot

    service, key, steps, markers = CASES[case]
    _, raw = snapshot(tmp_path, service, key, steps)
    operations = [request[1] for request, _, _ in steps]
    relative = f"snapshots/*/raw/{service}"
    assert [(r["service"], r["operation"], r["collector"]) for r in raw] == [
        (service, operation, key.replace("/", "_")) for operation in operations
    ]
    assert len(list(tmp_path.glob(f"{relative}/*/{EAST}-*.json.gz"))) == len(operations)
    values_operation = {
        "lambda": "GetFunctionConfiguration",
        "ecs": "DescribeTaskDefinition",
        "ssm": "GetParameters",
    }[service]
    assert [r["response"] for r in raw] == [
        {"markers": markers if operation == values_operation else []} for operation in operations
    ]


def test_bucket_replication_raw_layout_pins_pages_and_owner_scoped_reads(tmp_path):
    from tests.collect.aws.test_bucket_replication import capture
    from tests.collect.aws.test_store_settings import ACCOUNT, WEST

    root, saved = capture(tmp_path, "ok")
    index = json.loads((root / "raw/index.json").read_text())
    assert [row["path"] for row in index] == [
        f"raw/s3/ListBuckets/{EAST}-0001.json.gz",
        f"raw/s3/ListBuckets/{EAST}-0002.json.gz",
        f"raw/s3/GetBucketLocation/{EAST}-0001.json.gz",
        f"raw/s3/GetBucketReplication/{WEST}-0001.json.gz",
        f"raw/s3/GetBucketLocation/{EAST}-0002.json.gz",
        f"raw/s3/GetBucketReplication/{WEST}-0002.json.gz",
    ]
    raw = [json.loads(gzip.decompress((root / row["path"]).read_bytes())) for row in index]
    assert [record["params"] for record in raw] == [
        {},
        {},
        *([{"Bucket": "example-one", "ExpectedBucketOwner": ACCOUNT}] * 2),
        *([{"Bucket": "example-two", "ExpectedBucketOwner": ACCOUNT}] * 2),
    ]
    for index, row in zip((3, 5), saved["data"], strict=True):
        assert raw[index]["response"] == {"Rules": row["Rules"]}
        assert raw[index]["status"] == "success"
        assert raw[index]["response_metadata"] == {}


def test_access_point_sharing_raw_layout_pins_pages_and_omits_policy_text(tmp_path):
    from tests.collect.aws.test_access_point_sharing import capture
    from tests.collect.aws.test_s3_destinations import ACCOUNT

    root, _ = capture(tmp_path, "ok")
    index = json.loads((root / "raw/index.json").read_text())
    assert [row["path"] for row in index] == [
        f"raw/s3control/ListAccessPoints/{EAST}-0001.json.gz",
        f"raw/s3control/ListAccessPoints/{EAST}-0002.json.gz",
        f"raw/s3control/GetAccessPointPolicy/{EAST}-0001.json.gz",
    ]
    raw = [json.loads(gzip.decompress((root / row["path"]).read_bytes())) for row in index]
    assert [record["params"] for record in raw] == [
        {"AccountId": ACCOUNT},
        {"AccountId": ACCOUNT},
        {"AccountId": ACCOUNT, "Name": "example-point"},
    ]
    assert raw[-1]["response"] == {"PolicyPresent": True}
    assert all(record["response_metadata"] == {} for record in raw)


def test_log_retention_raw_layout_keeps_only_closed_paginated_evidence(tmp_path):
    from tests.collect.aws.test_log_retention import OP, OTHER, REGION, capture

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    root, _, _, raw = capture(tmp_path, session, "ok")
    index = json.loads((root / "raw/index.json").read_text())
    assert [(row["operation"], row["path"]) for row in index] == [
        (OP, f"raw/logs/{OP}/{REGION}-0001.json.gz"),
        (OP, f"raw/logs/{OP}/{REGION}-0002.json.gz"),
        (OP, f"raw/logs/{OP}/{OTHER}-0001.json.gz"),
    ]
    assert [row["response"] for row in raw] == [
        {"logGroups": [{"LogGroupName": "/example/finite", "RetentionDays": 30}]},
        {
            "logGroups": [
                {"LogGroupName": "/example/forever", "NeverExpires": True},
                {"LogGroupName": "/example/delivery", "RetentionDays": 1},
                {"LogGroupName": "/example/invalid"},
                {"LogGroupName": "/example/unknown"},
            ]
        },
    ]


def test_macie_discovery_raw_layout_keeps_only_closed_aggregate_evidence(tmp_path):
    from tests.collect.aws.test_macie import JOB_ONE, JOB_TWO, LIST, OTHER, REGION, STAT, capture

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    root, _, _ = capture(tmp_path, session, "ok")
    index = json.loads((root / "raw/index.json").read_text())
    assert [(row["operation"], row["path"]) for row in index] == [
        (LIST, f"raw/macie2/{LIST}/{REGION}-0001.json.gz"),
        (LIST, f"raw/macie2/{LIST}/{REGION}-0002.json.gz"),
        (STAT, f"raw/macie2/{STAT}/{REGION}-0001.json.gz"),
        (STAT, f"raw/macie2/{STAT}/{REGION}-0002.json.gz"),
        (STAT, f"raw/macie2/{STAT}/{REGION}-0003.json.gz"),
        (LIST, f"raw/macie2/{LIST}/{OTHER}-0001.json.gz"),
        (STAT, f"raw/macie2/{STAT}/{OTHER}-0001.json.gz"),
        (STAT, f"raw/macie2/{STAT}/{OTHER}-0002.json.gz"),
        (STAT, f"raw/macie2/{STAT}/{OTHER}-0003.json.gz"),
    ]
    jobs = [json.loads(gzip.decompress((root / row["path"]).read_bytes())) for row in index[:2]]
    assert [[job["JobId"] for job in rec["response"]["items"]] for rec in jobs] == [
        [JOB_ONE],
        [JOB_TWO],
    ]
    assert all(
        set(job) <= {"JobId", "JobStatus", "JobType", "CreatedAt", "LastRunError"}
        for rec in jobs
        for job in rec["response"]["items"]
    )
    assert all(rec["response_metadata"] == {} and rec["params"] == {} for rec in jobs)
