"""Exercise metadata-only full-snapshot evidence through real botocore HTTP parsers."""

import gzip
import json
from functools import partial
from urllib.parse import parse_qs

import boto3
import pytest
from botocore.awsrequest import AWSResponse

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext, run_collectors
from drystone.core.evidence import CollectionStatus
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST, Body, FixedSession

SSM = "ssm/parameters"
DYNAMO = "dynamodb/resource_policies"
INSTANCES = "rds/instance_iam_authentication"
CLUSTERS = "rds/cluster_iam_authentication"
KEYS = {SSM, DYNAMO, INSTANCES, CLUSTERS}
MARKER = "DO_NOT_PERSIST_SENTINEL"
DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": {"Effect": "Allow", "Action": "dynamodb:Query", "Principal": "*"},
}
FLAG = "IAMDatabaseAuthenticationEnabled"
NEXT = "next-page"


def _arn(table):
    return f"arn:aws:dynamodb:{EAST}:{ACCOUNT}:table/{table}"


def _snapshot_collectors():
    return [c for c in default_collectors() if KEYS.intersection(c.produces)]


def _rds(operation, *, rows=(), marker=None):
    member = "DBInstance" if operation == "DescribeDBInstances" else "DBCluster"
    token = f"<Marker>{marker}</Marker>" if marker else ""
    items = "".join(
        f"<{member}><{member}Identifier>{name}</{member}Identifier>"
        + (f"<{FLAG}>{str(flag).lower()}</{FLAG}>" if flag is not None else "")
        + f"<Endpoint><Address>{MARKER}</Address><Port>9999</Port></Endpoint>"
        f"<MasterUsername>{MARKER}</MasterUsername><Engine>{MARKER}</Engine></{member}>"
        for name, flag in rows
    )
    return (
        f"<{operation}Response><{operation}Result>{token}"
        f"<{member}s>{items}</{member}s></{operation}Result>"
        f"<ResponseMetadata><RequestId>{MARKER}</RequestId></ResponseMetadata>"
        f"</{operation}Response>"
    )


def _scenario(steps, regions=(EAST,)):
    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    reads = []
    clients = {}

    def respond(service, region, request, event_name, **kwargs):
        operation = event_name.rsplit(".", 1)[-1]
        if service == "rds":
            params = {name: values[0] for name, values in parse_qs(request.body).items()}
            assert params.pop("Action") == operation
            del params["Version"]
        else:
            params = json.loads(request.body)
        reads.append((service, region, operation, params))
        expected, status, body = steps[len(reads) - 1]
        assert reads[-1] == expected
        encoded = body if isinstance(body, str) else json.dumps(body)
        return AWSResponse(
            request.url, status, {"x-amzn-requestid": MARKER}, Body(encoded.encode())
        )

    def inject(parsed, **kwargs):
        parsed["Unrelated"] = MARKER
        for row in parsed.get("Parameters", []):
            row["Value"] = MARKER

    for service, region, *_ in (step[0] for step in steps):
        if (service, region) in clients:
            continue
        client = clients[service, region] = session.client(service, region_name=region)
        client.meta.events.register("before-send", partial(respond, service, region))
        for op in (item[0][2] for item in steps if item[0][:2] == (service, region)):
            client.meta.events.register_first(f"after-call.{service}.{op}", inject, unique_id=op)
    return CollectionContext(FixedSession(clients), ACCOUNT, regions=regions), reads


def _step(service, operation, body, *, region=EAST, status=200, **params):
    return (service, region, operation, params), status, body


def _error(code):
    return {"__type": code, "message": MARKER}


def _archive(root, service, operation, region=EAST):
    return [
        json.loads(gzip.decompress(path.read_bytes()))
        for path in sorted((root / "raw" / service / operation).glob(f"{region}-*.json.gz"))
    ]


def _saved(root, key, region=EAST):
    return json.loads((root / "evidence" / key / f"{region}.json").read_text())


def test_full_snapshot_projects_metadata_and_lists_each_confirmed_region(tmp_path):
    parameter = {
        "Name": "/app/secure",
        "Type": "SecureString",
        "KeyId": "alias/example",
        "Tier": "Advanced",
        "LastModifiedDate": 1767225600,
    }
    plain = {"Name": "/app/plain", "Type": "String"}
    ssm = "DescribeParameters"
    ddb = "GetResourcePolicy"
    ins, clu = "DescribeDBInstances", "DescribeDBClusters"
    steps = [
        _step(
            "ssm", ssm, {"Parameters": [{**parameter, "Description": MARKER}], "NextToken": MARKER}
        ),
        _step("ssm", ssm, {"Parameters": [plain]}, NextToken=MARKER),
        _step("ssm", ssm, {"Parameters": []}, region=WEST),
        _step(
            "dynamodb", "ListTables", {"TableNames": ["allow"], "LastEvaluatedTableName": "allow"}
        ),
        _step(
            "dynamodb",
            "ListTables",
            {"TableNames": ["absent", "denied", "vanished", "malformed"]},
            ExclusiveStartTableName="allow",
        ),
        _step(
            "dynamodb",
            ddb,
            {"Policy": json.dumps(DOCUMENT), "RevisionId": MARKER},
            ResourceArn=_arn("allow"),
        ),
        _step(
            "dynamodb",
            ddb,
            _error("PolicyNotFoundException"),
            status=400,
            ResourceArn=_arn("absent"),
        ),
        _step(
            "dynamodb", ddb, _error("AccessDeniedException"), status=400, ResourceArn=_arn("denied")
        ),
        _step(
            "dynamodb",
            ddb,
            _error("ResourceNotFoundException"),
            status=400,
            ResourceArn=_arn("vanished"),
        ),
        _step("dynamodb", ddb, {"Policy": MARKER}, ResourceArn=_arn("malformed")),
        _step("dynamodb", "ListTables", {"TableNames": []}, region=WEST),
        _step("rds", ins, _rds(ins, rows=[("db-one", True)], marker=MARKER)),
        _step("rds", ins, _rds(ins, rows=[("db-two", False)]), Marker=MARKER),
        _step("rds", clu, _rds(clu, rows=[("cluster-one", True)])),
        _step("rds", ins, _rds(ins), region=WEST),
        _step("rds", clu, _rds(clu), region=WEST),
    ]
    ctx, reads = _scenario(steps, regions=(EAST, WEST))
    result = take_snapshot(tmp_path, ctx, collectors=_snapshot_collectors())
    root = tmp_path / "snapshots" / result.name
    assert reads == [step[0] for step in steps]

    parameter["LastModifiedDate"] = "2026-01-01T00:00:00Z"
    assert _saved(root, SSM)["data"] == [parameter, plain]
    assert [r["response"] for r in _archive(root, "ssm", ssm)] == [
        {"Parameters": [parameter]},
        {"Parameters": [plain]},
    ]
    assert [r["response"] for r in _archive(root, "dynamodb", "ListTables")] == [
        {"TableNames": ["allow"]},
        {"TableNames": ["absent", "denied", "vanished", "malformed"]},
    ]
    policies = _saved(root, DYNAMO)["data"]
    assert policies == {
        _arn("allow"): {"status": "readable", "Policy": DOCUMENT},
        _arn("absent"): {"status": "verified absence"},
        _arn("denied"): {"status": "unreadable", "error_code": "AccessDeniedException"},
        _arn("vanished"): {"status": "unreadable", "error_code": "ResourceNotFoundException"},
        _arn("malformed"): {"status": "malformed"},
    }
    for record in _archive(root, "dynamodb", ddb):
        arn = record["params"]["ResourceArn"]
        assert record["params"] == {"ResourceArn": arn}
        assert record["coverage"] == policies[arn]["status"]
        code = {
            _arn("absent"): "PolicyNotFoundException",
            _arn("denied"): "AccessDeniedException",
            _arn("vanished"): "ResourceNotFoundException",
        }.get(arn)
        assert record["error"] == ({"code": code} if code else None)
        assert record["response"] == (
            None if code else {"Policy": DOCUMENT} if arn == _arn("allow") else {}
        )
    db_rows = [
        {"DBInstanceIdentifier": "db-one", FLAG: True},
        {"DBInstanceIdentifier": "db-two", FLAG: False},
    ]
    cluster_rows = [{"DBClusterIdentifier": "cluster-one", FLAG: True}]
    assert _saved(root, INSTANCES)["data"] == db_rows
    assert _saved(root, CLUSTERS)["data"] == cluster_rows
    assert [r["response"] for r in _archive(root, "rds", ins)] == [
        {"DBInstances": [row]} for row in db_rows
    ]
    assert [r["response"] for r in _archive(root, "rds", clu)] == [{"DBClusters": cluster_rows}]
    for key in KEYS:
        saved = _saved(root, key, WEST)
        assert saved["status"] == "collected"
        assert saved["data"] == ({} if key == DYNAMO else [])
    for path in root.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            if path.suffix == ".gz":
                raw = gzip.decompress(raw)
            assert MARKER.encode() not in raw, path
    assert verify_snapshot(root).ok


@pytest.mark.parametrize("key", [SSM, DYNAMO, INSTANCES, CLUSTERS])
def test_failed_page_is_not_an_empty_or_partial_listing(key):
    if key == SSM:
        steps = [
            _step(
                "ssm",
                "DescribeParameters",
                {"Parameters": [{"Name": "p", "Type": "String"}], "NextToken": NEXT},
            ),
            _step(
                "ssm",
                "DescribeParameters",
                _error("AccessDeniedException"),
                status=400,
                NextToken=NEXT,
            ),
        ]
    elif key == DYNAMO:
        steps = [
            _step(
                "dynamodb", "ListTables", {"TableNames": ["abc"], "LastEvaluatedTableName": "abc"}
            ),
            _step(
                "dynamodb",
                "ListTables",
                _error("AccessDeniedException"),
                status=400,
                ExclusiveStartTableName="abc",
            ),
        ]
    else:
        ins, clu = "DescribeDBInstances", "DescribeDBClusters"
        steps = []
        for operation, selected in ((ins, key == INSTANCES), (clu, key == CLUSTERS)):
            steps.append(
                _step(
                    "rds",
                    operation,
                    _rds(operation, rows=[("db", True)], marker=NEXT if selected else None),
                )
            )
            if selected:
                steps.append(
                    _step(
                        "rds",
                        operation,
                        f"<ErrorResponse><Error><Code>AccessDenied</Code><Message>{MARKER}</Message></Error></ErrorResponse>",
                        status=403,
                        Marker=NEXT,
                    )
                )
    ctx, reads = _scenario(steps)
    snapshot = run_collectors(ctx, [c for c in _snapshot_collectors() if key in c.produces])
    assert reads == [step[0] for step in steps]
    result = snapshot.get(key, EAST)
    assert result.status is CollectionStatus.access_denied
    assert result.data is None
    assert (
        result.error_message
        == result.error_code
        == ("AccessDenied" if key in {INSTANCES, CLUSTERS} else "AccessDeniedException")
    )
    if key in {INSTANCES, CLUSTERS}:
        other = CLUSTERS if key == INSTANCES else INSTANCES
        assert snapshot.get(other, EAST).status is CollectionStatus.collected


def test_rds_does_not_invent_false_for_an_omitted_flag():
    ins, clu = "DescribeDBInstances", "DescribeDBClusters"
    steps = [
        _step("rds", ins, _rds(ins, rows=[("unknown-db", None)])),
        _step("rds", clu, _rds(clu)),
    ]
    ctx, reads = _scenario(steps)
    snapshot = run_collectors(ctx, [c for c in _snapshot_collectors() if INSTANCES in c.produces])
    assert reads == [step[0] for step in steps]
    unknown = snapshot.get(INSTANCES, EAST)
    assert unknown.status is CollectionStatus.collected
    assert unknown.data == ({"DBInstanceIdentifier": "unknown-db"},)
