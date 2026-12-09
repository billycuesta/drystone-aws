"""Exercise real botocore paginators and inspect saved metadata and raw archives."""

import gzip
import json
from functools import partial
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest
from botocore.config import Config

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_public_storage import response
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, FixedSession

RDS = "rds/instance_exposure"
EKS = "eks/endpoint_access"
SECRET = "never-save-this-value"


@pytest.mark.parametrize("fail_second_page", [False, True])
def test_collect_metadata_and_archive_only_allowlisted_fields(tmp_path, fail_second_page):
    seen = []

    def reply(service, request, **_):
        url = urlsplit(request.url)
        seen.append((service, url.path))
        if service == "rds":
            params = parse_qs(
                request.body.decode() if isinstance(request.body, bytes) else request.body
            )
            op = params["Action"][0]
            assert op == "DescribeDBInstances"
            second = "Marker" in params
            if second:
                assert params["Marker"] == ["more"]
                if fail_second_page:
                    return response(
                        request,
                        f"<ErrorResponse><Error><Code>AccessDenied</Code><Message>{SECRET}</Message></Error></ErrorResponse>",
                        403,
                    )
            token = "" if second else "<Marker>more</Marker>"
            name = "second" if second else "ledger"
            return response(
                request,
                f"""<DescribeDBInstancesResponse><DescribeDBInstancesResult>{token}
                <DBInstances><DBInstance><DBInstanceIdentifier>{name}</DBInstanceIdentifier>
                <PubliclyAccessible>true</PubliclyAccessible><Engine>aurora-postgresql</Engine>
                <Endpoint><Address>{SECRET}</Address><Port>5432</Port></Endpoint>
                <MasterUsername>{SECRET}</MasterUsername><MasterUserSecret><SecretArn>{SECRET}</SecretArn></MasterUserSecret>
                <DBSubnetGroup><VpcId>vpc-a</VpcId><Subnets><Subnet><SubnetIdentifier>subnet-a</SubnetIdentifier></Subnet></Subnets></DBSubnetGroup>
                <VpcSecurityGroups><VpcSecurityGroupMembership><VpcSecurityGroupId>sg-a</VpcSecurityGroupId></VpcSecurityGroupMembership></VpcSecurityGroups>
                </DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>""",
            )
        if url.path == "/clusters":
            body = (
                {"clusters": ["good"], "nextToken": "more"}
                if not url.query
                else {"clusters": ["unreadable"]}
            )
        elif url.path == "/clusters/unreadable":
            return response(
                request, json.dumps({"__type": "AccessDeniedException", "message": SECRET}), 403
            )
        else:
            assert url.path == "/clusters/good"
            body = {
                "cluster": {
                    "name": "good",
                    "endpoint": SECRET,
                    "certificateAuthority": {"data": SECRET},
                    "identity": {"oidc": {"issuer": SECRET}},
                    "encryptionConfig": [{"provider": {"keyArn": SECRET}}],
                    "resourcesVpcConfig": {
                        "endpointPublicAccess": True,
                        "endpointPrivateAccess": True,
                        "publicAccessCidrs": ["0.0.0.0/0"],
                        "vpcId": "vpc-a",
                        "subnetIds": ["subnet-a"],
                        "securityGroupIds": ["sg-a"],
                        "clusterSecurityGroupId": "sg-cluster",
                    },
                }
            }
        return response(request, json.dumps(body))

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = {}
    for service in ("rds", "eks"):
        client = clients[service, EAST] = session.client(
            service, region_name=EAST, config=Config(retries={"max_attempts": 0})
        )
        client.meta.events.register("before-send", partial(reply, service))
    ctx = CollectionContext(FixedSession(clients), ACCOUNT, regions=(EAST,))
    collectors = [c for c in default_collectors() if set(c.produces) & {RDS, EKS}]
    assert collectors, "missing managed exposure collectors"
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    assert len(seen) == 6
    db = _saved(root, RDS)
    if fail_second_page:
        assert db["status"] == "access_denied" and db.get("data") is None
    else:
        assert [row["DBInstanceIdentifier"] for row in db["data"]] == ["ledger", "second"]
        assert db["data"][0] == {
            "DBInstanceIdentifier": "ledger",
            "Engine": "aurora-postgresql",
            "PubliclyAccessible": True,
            "Endpoint": {"Port": 5432},
            "DBSubnetGroup": {"VpcId": "vpc-a", "Subnets": [{"SubnetIdentifier": "subnet-a"}]},
            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-a"}],
        }
    good, gap = _saved(root, EKS)["data"]
    assert good["resourcesVpcConfig"]["publicAccessCidrs"] == ["0.0.0.0/0"]
    assert gap["name"] == "unreadable" and gap["resourcesVpcConfigStatus"] == "access_denied"
    assert "resourcesVpcConfig" not in gap
    archives = list(root.rglob("*.json.gz"))
    assert len(archives) == len(seen)
    for p in [*archives, *root.rglob("*.json"), *root.rglob("*.jsonl")]:
        data = gzip.decompress(p.read_bytes()).decode() if p.suffix == ".gz" else p.read_text()
        assert SECRET not in data, p
