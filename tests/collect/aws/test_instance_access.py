"""Instance access reads retain only the identifiers and observations needed by 6.11."""

import json
from urllib.parse import parse_qs

import pytest
from botocore.config import Config

from drystone.audit.integrity import verify_snapshot
from drystone.collect.aws import default_collectors
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response

REGION = "eu-west-1"
SSM = "ssm/managed_instances"
KEYS = "ec2/key_pairs"
EC2 = "inventory/ec2_instances"
FIRST = "i-00000000000000001"
SECOND = "i-00000000000000002"
PRIVATE = "do-not-archive-access-test"


@pytest.mark.parametrize("mode", ["ok", "empty", "failed", "repeat", "bad_page", "bad_token"])
def test_instance_access_snapshot_uses_closed_regional_reads(tmp_path, session, mode):
    seen = []
    filters = [{"Key": "ResourceType", "Values": ["EC2Instance"]}]

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        if operation == "DescribeKeyPairs":
            params = parse_qs(request.body)
            seen.append((operation, params))
            assert params["IncludePublicKey"] == ["false"]
            return response(
                request,
                "<DescribeKeyPairsResponse><keySet><item><keyName>ops</keyName>"
                "<createTime>2025-01-02T03:04:05Z</createTime>"
                f"<publicKey>{PRIVATE}</publicKey><keyFingerprint>{PRIVATE}</keyFingerprint>"
                "</item><item><keyName>unknown-age</keyName></item></keySet>"
                "</DescribeKeyPairsResponse>",
            )
        assert operation == "DescribeInstanceInformation"
        params = json.loads(request.body)
        seen.append((operation, params))
        if "NextToken" not in params:
            if mode == "empty":
                return response(request, '{"InstanceInformationList": []}')
            return response(
                request,
                json.dumps(
                    {
                        "InstanceInformationList": [
                            {"InstanceId": FIRST, "PingStatus": "Online", "ComputerName": PRIVATE}
                        ],
                        "NextToken": PRIVATE,
                    }
                ),
            )
        if mode == "failed":
            return response(
                request, json.dumps({"__type": "AccessDeniedException", "message": PRIVATE}), 403
            )
        second = {"InstanceInformationList": [{"InstanceId": SECOND, "PingStatus": [PRIVATE]}]}
        if mode == "repeat":
            second["NextToken"] = PRIVATE
        elif mode == "bad_page":
            second = {}
        elif mode == "bad_token":
            second["NextToken"] = []
        return response(request, json.dumps(second))

    clients = {}
    for service in ("ec2", "ssm"):
        client = session.client(
            service, region_name=REGION, config=Config(retries={"max_attempts": 0})
        )
        client.meta.events.register("before-send", reply)
        clients[service, REGION] = client
    ctx, _ = context(clients, (REGION,))
    owners = [c for c in default_collectors() if c.produces.keys() & {SSM, KEYS}]
    assert {key: api for c in owners for key, api in c.produces.items()} == {
        SSM: ("ssm:DescribeInstanceInformation",),
        KEYS: ("ec2:DescribeKeyPairs",),
    }
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    keys = _saved(root, KEYS, REGION)
    ssm = _saved(root, SSM, REGION)
    (raw_keys,) = _archive(root, "ec2", "DescribeKeyPairs", REGION)
    raw_ssm = _archive(root, "ssm", "DescribeInstanceInformation", REGION)
    assert PRIVATE not in json.dumps([keys, ssm, raw_keys, raw_ssm])
    assert keys["status"] == "collected"
    assert (
        keys["data"]
        == raw_keys["response"]["KeyPairs"]
        == [
            {"KeyName": "ops", "CreateTime": "2025-01-02T03:04:05Z"},
            {"KeyName": "unknown-age"},
        ]
    )
    assert [params for op, params in seen if op == "DescribeInstanceInformation"] == [
        {"Filters": filters},
        *([] if mode == "empty" else [{"Filters": filters, "NextToken": PRIVATE}]),
    ]
    assert [op for op, _ in seen] == [
        *["DescribeInstanceInformation"] * (1 if mode == "empty" else 2),
        "DescribeKeyPairs",
    ]
    assert len(raw_ssm) == (1 if mode == "empty" else 2)
    assert all(record["params"] == {} for record in [raw_keys, *raw_ssm])
    if mode == "ok":
        expected = [{"InstanceId": FIRST, "PingStatus": "Online"}, {"InstanceId": SECOND}]
        assert ssm["status"] == "collected" and ssm["data"] == expected
        assert [
            row for page in raw_ssm for row in page["response"]["InstanceInformationList"]
        ] == expected
    elif mode == "empty":
        assert ssm["status"] == "collected" and ssm["data"] == []
    else:
        assert ssm["status"] in {"error", "access_denied"} and ssm["data"] is None
    assert verify_snapshot(root).ok


def test_instance_key_name_extends_the_existing_inventory_read(tmp_path, session):
    calls = []

    def reply(request, event_name, **_):
        operation = event_name.rsplit(".", 1)[-1]
        calls.append(operation)
        if operation == "DescribeRegions":
            body = (
                "<DescribeRegionsResponse><regionInfo><item>"
                f"<regionName>{REGION}</regionName><optInStatus>opt-in-not-required</optInStatus>"
                "</item></regionInfo></DescribeRegionsResponse>"
            )
        elif operation == "DescribeInstances":
            body = (
                "<DescribeInstancesResponse><reservationSet><item><instancesSet>"
                f"<item><instanceId>{FIRST}</instanceId><keyName>ops</keyName>"
                f"<privateDnsName>{PRIVATE}</privateDnsName></item>"
                f"<item><instanceId>{SECOND}</instanceId></item>"
                f"<item><instanceId>{FIRST[:-1]}3</instanceId></item>"
                "</instancesSet></item></reservationSet></DescribeInstancesResponse>"
            )
        else:
            body = f"<{operation}Response/>"
        return response(request, body)

    def malformed(parsed, event_name, **_):
        # EC2 XML models this as a string. Inject a bad parsed field to test the allowlist.
        if event_name == "after-call.ec2.DescribeInstances":
            parsed["Reservations"][0]["Instances"][2]["KeyName"] = {"invalid": PRIVATE}

    clients = {}
    for region in ("us-east-1", REGION):
        client = session.client("ec2", region_name=region)
        client.meta.events.register("before-send", reply)
        clients["ec2", region] = client
    clients["ec2", REGION].meta.events.register_first("after-call.*.*", malformed)
    ctx, _ = context(clients, (REGION,))
    result = take_snapshot(tmp_path, ctx, kind="inventory")
    root = tmp_path / "snapshots" / result.name
    assert result.snapshot.manifest.parameters["ec2_instance_key_names"] is True
    assert calls.count("DescribeInstances") == 1
    (raw,) = _archive(root, "ec2", "DescribeInstances", REGION)
    saved = _saved(root, EC2, REGION)
    assert (
        saved["data"]["resources"]
        == raw["response"]["Reservations"][0]["Instances"]
        == [
            {"InstanceId": FIRST, "IamInstanceProfile": None, "KeyName": "ops"},
            {"InstanceId": SECOND, "IamInstanceProfile": None},
            {"InstanceId": FIRST[:-1] + "3", "IamInstanceProfile": None, "KeyNameMalformed": True},
        ]
    )
    assert PRIVATE not in json.dumps([saved, raw])
