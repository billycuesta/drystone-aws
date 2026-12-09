"""Saved storage configuration is a signal, not a network reachability verdict."""

import pytest

from drystone.facts.exposure import ITEM_FACTS, exposure_fact
from tests.facts.test_tables import entry

REGION = "us-east-1"
ACCOUNT = "s3/account_public_access_block"
BUCKETS = "s3/bucket_public_access"
POLICIES = "s3/bucket_policies"
POINTS = "s3/access_points"
EBS = "ec2/snapshot_sharing"
AMI = "ec2/image_sharing"
DB = "rds/snapshot_sharing"
CLUSTER = "rds/cluster_snapshot_sharing"
ECR = "ecr/repository_policies"
FLAGS = ("BlockPublicPolicy", "RestrictPublicBuckets", "BlockPublicAcls", "IgnorePublicAcls")
GRANT = {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "*:*"}
PUBLIC_ACL = {
    "Grantee": {
        "Type": "Group",
        "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    },
    "Permission": "READ",
}


def block(*enabled):
    return {flag: flag in enabled for flag in FLAGS}


def saved(rows):
    return {
        (key, region): (entry(key, region, data), "saved") for (key, region), data in rows.items()
    }


def storage_fact(rows, region_filter=None):
    return exposure_fact(
        ITEM_FACTS["2.6"], saved(rows), regions=[REGION], region_filter=region_filter
    )


def bucket_sources(account=(), bucket=(), grant=GRANT, acl=()):
    return {
        (ACCOUNT, "global"): block(*account),
        (BUCKETS, "global"): [
            {
                "Name": "test-bucket",
                "Region": REGION,
                "PublicAccessBlock": block(*bucket),
                "Grants": list(acl),
                "Website": True,
            }
        ],
        (POLICIES, "global"): [
            {
                "bucket": "test-bucket",
                "region": REGION,
                "status": "readable",
                "policy": {"status": "readable", "Policy": {"Statement": grant}},
            }
        ],
    }


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("level", ["account", "bucket"])
def test_only_the_applicable_path_is_blocked(flag, level):
    kwargs = {level: (flag,)}
    policy = storage_fact(bucket_sources(**kwargs))["rows"][0]
    acl = storage_fact(
        bucket_sources(**kwargs, acl=[PUBLIC_ACL], grant={**GRANT, "Principal": "123456789012"})
    )["rows"][0]
    assert policy["values"]["status"] == (
        "not_public" if flag == "RestrictPublicBuckets" else "public"
    )
    assert acl["values"]["status"] == ("not_public" if flag == "IgnorePublicAcls" else "public")
    assert policy["values"]["website"] is True
    assert set(policy["evidence_keys"]) == {(key, "global") for key in (ACCOUNT, BUCKETS, POLICIES)}


def test_scoped_bucket_policy_is_public_with_preventive_setting_only():
    rows = bucket_sources(bucket=("BlockPublicPolicy",), grant={**GRANT, "Action": "s3:GetObject"})
    result = storage_fact(rows)["rows"][0]["values"]
    assert (result["status"], result["policy"], result["policy_path"]) == ("public", "yes", "yes")


@pytest.mark.parametrize("missing", [BUCKETS, POLICIES])
def test_missing_listing_is_a_gap(missing):
    rows = bucket_sources(account=("BlockPublicPolicy",), bucket=("BlockPublicAcls",))
    del rows[missing, "global"]
    fact = storage_fact(rows)
    assert fact["rows"][0]["values"]["status"] == "unknown"
    assert fact["coverage"][0]["values"]["unknown"] == (missing,)


def test_cloudtrail_style_policy_is_not_public_without_block_settings_enabled():
    grant = {
        "Effect": "Allow",
        "Principal": {"Service": "cloudtrail.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": "arn:aws:s3:::test-bucket/AWSLogs/123456789012/*",
        "Condition": {
            "StringEquals": {
                "aws:SourceArn": "arn:aws:cloudtrail:us-east-1:123456789012:trail/example"
            }
        },
    }
    result = storage_fact(bucket_sources(grant=grant))["rows"][0]["values"]
    assert (result["status"], result["policy"], result["policy_path"]) == ("not_public", "no", "no")


@pytest.mark.parametrize("level", ["account", "bucket"])
def test_unknown_policy_is_neutralized_by_restrict_public_buckets(level):
    rows = bucket_sources(
        grant={**GRANT, "NotAction": "s3:GetObject"}, **{level: ("RestrictPublicBuckets",)}
    )
    result = storage_fact(rows)["rows"][0]["values"]
    assert (result["status"], result["policy"], result["policy_path"]) == (
        "not_public",
        "unknown",
        "no",
    )


def test_missing_block_and_unknown_policy_stay_unknown():
    rows = bucket_sources()
    del rows[ACCOUNT, "global"]
    fact = storage_fact(rows)
    assert fact["rows"][0]["values"]["status"] == "unknown"
    assert any(ACCOUNT in row["values"]["unknown"] for row in fact["coverage"])
    rows = bucket_sources(
        account=("BlockPublicPolicy",), grant={**GRANT, "NotAction": "s3:GetObject"}
    )
    result = storage_fact(rows)["rows"][0]["values"]
    assert result["policy"] == "unknown" and result["status"] == "unknown"
    rows = bucket_sources()
    del rows[BUCKETS, "global"][0]["PublicAccessBlock"]
    assert storage_fact(rows)["rows"][0]["values"]["status"] == "unknown"


def test_regional_sharing_public_unknown_and_specific_accounts():
    rows = {
        (EBS, REGION): [
            {"SnapshotId": "snap-specific", "Shares": ["210987654321"]},
            {"SnapshotId": "snap-all", "Shares": ["all", "109876543210"]},
        ],
        (AMI, REGION): [{"ImageId": "ami-unreadable", "SharesStatus": "access_denied"}],
        (DB, REGION): [{"DBSnapshotIdentifier": "db-all", "Shares": ["all"]}],
        (CLUSTER, REGION): [{"DBClusterSnapshotIdentifier": "cluster-all", "Shares": ["all"]}],
        (ECR, REGION): [
            {
                "RepositoryName": "registry-all",
                "Status": "collected",
                "Document": {"Statement": {**GRANT, "Action": "ecr:BatchGetImage"}},
            },
            {"RepositoryName": "registry-none", "Status": "not_found"},
        ],
        (POINTS, REGION): [
            {
                "Name": "vpc-point",
                "Bucket": "any",
                "NetworkOrigin": "VPC",
                "PublicAccessBlock": block(*FLAGS),
            }
        ],
    }
    fact = storage_fact(rows, REGION)
    assert fact["counts"]["public"] == 4
    values = {row["values"]["resource"]: row["values"] for row in fact["rows"]}
    assert values["snap-specific"]["status"] == "not_public"
    assert values["snap-specific"]["accounts"] == ("210987654321",)
    assert values["snap-all"]["accounts"] == ("109876543210",)
    assert values["ami-unreadable"]["status"] == "unknown"
    assert values["registry-none"]["status"] == "not_public"
    assert values["vpc-point"]["network_origin"] == "VPC"
    assert values["vpc-point"]["public_access_block"] == block(*FLAGS)
    assert storage_fact(rows, "us-west-2")["rows"] == []
