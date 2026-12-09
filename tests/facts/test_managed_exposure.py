"""Managed-service exposure and policy evidence, without live traffic."""

from copy import deepcopy

import pytest

from tests.facts.test_exposure import exposure_fixture, fact
from tests.facts.test_network_paths import ENIS, GROUPS, REGION, ROUTES

RDS = "rds/instance_exposure"
EKS = "eks/endpoint_access"
ANALYZERS = "accessanalyzer/analyzers"
FINDINGS = "accessanalyzer/findings"
CLUSTERS = "inventory/rds_clusters"
DB_ARN = f"arn:aws:rds:{REGION}:123456789012:db:ledger"
ANALYZER = f"arn:aws:access-analyzer:{REGION}:123456789012:analyzer/external"


def managed_sources(*, routed=True, requester=DB_ARN):
    rows = exposure_fixture(routed=routed)
    interface = rows[ENIS][0]
    del interface["Attachment"]
    interface.update(RequesterId=requester, Description="RDSNetworkInterface")
    rows[GROUPS][0].update(FromPort=5432, ToPort=5432)
    rows[RDS] = [
        {
            "DBInstanceIdentifier": "ledger",
            "DBInstanceArn": DB_ARN,
            "Engine": "aurora-postgresql",
            "PubliclyAccessible": True,
            "DBSubnetGroup": {"VpcId": "vpc-one", "Subnets": [{"SubnetIdentifier": "subnet-a"}]},
            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-a"}],
            "Endpoint": {"Port": 5432},
        },
        {"DBInstanceIdentifier": "internal-db", "PubliclyAccessible": False},
    ]
    rows[EKS] = [
        {
            "name": name,
            "resourcesVpcConfig": {
                "endpointPublicAccess": public,
                "endpointPrivateAccess": True,
                "publicAccessCidrs": cidrs,
                "vpcId": "vpc-one",
            },
        }
        for name, public, cidrs in [
            ("open-kube", True, ["0.0.0.0/0"]),
            ("limited-kube", True, ["198.51.100.0/24"]),
            ("private-kube", False, ["0.0.0.0/0"]),
        ]
    ]
    return rows


def policy_sources():
    return {
        ANALYZERS: [{"arn": ANALYZER, "type": "ACCOUNT", "status": "ACTIVE"}],
        FINDINGS: [
            {
                "analyzerArn": ANALYZER,
                "id": status.lower(),
                "resource": f"arn:aws:s3:::example-{status.lower()}",
                "resourceType": "AWS::S3::Bucket",
                "status": status,
                "isPublic": True,
                "principal": {"AWS": "*"},
                "action": ["s3:GetObject"],
            }
            for status in ("ARCHIVED", "ACTIVE", "RESOLVED")
        ],
    }


@pytest.mark.parametrize(
    ("routed", "requester", "effective", "reason"),
    [
        (True, DB_ARN, True, "reachable"),
        (False, DB_ARN, False, "unreachable"),
        (True, "amazon-rds", True, "reachable"),
    ],
)
def test_database_needs_attributed_reachable_endpoint(routed, requester, effective, reason):
    rows = managed_sources(routed=routed, requester=requester)
    result = fact("2.8", rows)
    by_name = {row["values"]["resource"]: row for row in result["rows"]}
    db = by_name["ledger"]
    assert db["values"]["status"] == ("effective" if effective else "apparent")
    assert db["values"]["reason"] == reason
    assert db["values"]["port"] == 5432
    assert (RDS, REGION) in db["evidence_keys"] and (ENIS, REGION) in db["evidence_keys"]
    assert by_name["open-kube"]["values"]["status"] == "world_open"
    assert by_name["limited-kube"]["values"]["cidrs"] == ("198.51.100.0/24",)
    assert set(by_name) == {"ledger", "open-kube", "limited-kube"}
    assert result["not_applicable"] is None
    if effective:
        assert result["rows"][0] == db
        assert (GROUPS, REGION) in db["evidence_keys"]
        rows[RDS][0]["Endpoint"]["Port"] = 6432
        assert not any(r["values"]["status"] == "effective" for r in fact("2.8", rows)["rows"])


def test_absence_proposal_requires_complete_unfiltered_scope():
    empty = {RDS: [], EKS: [], CLUSTERS: {"count": 0, "resources": []}}
    assert fact("2.8", empty)["not_applicable"]
    assert not fact("2.8", empty, region_filter=REGION)["not_applicable"]
    assert not fact("2.8", {RDS: [], CLUSTERS: empty[CLUSTERS]})["not_applicable"]
    empty[CLUSTERS] = {"count": 1, "resources": [{"DBClusterIdentifier": "aurora"}]}
    assert not fact("2.8", empty)["not_applicable"]
    empty[CLUSTERS] = {"count": 0, "resources": []}
    empty["rds/cluster_iam_authentication"] = [{"DBClusterIdentifier": "aurora"}]
    assert not fact("2.8", empty)["not_applicable"]


def private_subnet_sources():
    rows = managed_sources(routed=False, requester="amazon-rds")
    rows[ROUTES][0]["Routes"] = [
        {"DestinationCidrBlock": "0.0.0.0/0", "State": "active", "NatGatewayId": "nat-a"}
    ]
    nat = "ec2/nat_gateways"
    rows[nat] = [
        {"NatGatewayId": "nat-a", "VpcId": "vpc-one", "SubnetId": "subnet-b", "State": "available"}
    ]
    return rows


def test_nat_only_subnet_does_not_make_public_database_effective():
    db = _database_facts(private_subnet_sources())["ledger"]
    assert db["values"]["status"] == "apparent" and db["values"]["reason"] == "unreachable"
    assert {(ROUTES, REGION), ("ec2/nat_gateways", REGION)} <= set(db["evidence_keys"])
    assert db["values"]["interface_attributions"][0]["attribution"] == "inferred"


def _database_facts(rows):
    return {
        row["values"]["resource"]: row
        for row in fact("2.8", rows)["rows"]
        if row["kind"] == "managed_database"
    }


def ambiguous_sources():
    rows = managed_sources(requester="amazon-rds")
    ledger = rows[RDS][0]
    for name in ("sibling", "private-sibling"):
        candidate = deepcopy(ledger)
        candidate.update(DBInstanceIdentifier=name, DBInstanceArn=DB_ARN.replace("ledger", name))
        candidate["PubliclyAccessible"] = name == "sibling"
        rows[RDS].append(candidate)
    return rows


def test_unique_inference_reports_match_basis():
    db = _database_facts(managed_sources(requester="amazon-rds"))["ledger"]
    (inference,) = db["values"]["interface_attributions"]
    assert db["vpc"] == "vpc-one"
    assert inference == {
        "interface": "eni-public",
        "attribution": "inferred",
        "subnet": "subnet-a",
        "groups": ("sg-a",),
        "other_candidates": (),
    }


def test_ambiguous_interface_is_evaluated_at_each_public_database_port():
    rows = ambiguous_sources()
    result = _database_facts(rows)
    assert set(result) == {"ledger", "sibling"}
    for name, peer in [("ledger", "sibling"), ("sibling", "ledger")]:
        values = result[name]["values"]
        assert values["status"] == "effective"
        (inference,) = values["interface_attributions"]
        assert inference["attribution"] == "inferred_ambiguous"
        assert inference["other_candidates"] == tuple(sorted((peer, "private-sibling")))
    rows[RDS][-2]["Endpoint"]["Port"] = 6432
    changed = _database_facts(rows)
    assert changed["ledger"]["values"]["status"] == "effective"
    assert changed["sibling"]["values"]["status"] == "apparent"
    rows[RDS].reverse()
    assert _database_facts(rows) == changed


@pytest.mark.parametrize(
    "eni_fields",
    [
        {"VpcId": "vpc-other"},
        {"SubnetId": "subnet-other"},
        {"Groups": [{"GroupId": "sg-a"}, {"GroupId": "sg-extra"}]},
        {"RequesterId": "other"},
    ],
)
def test_every_key_is_required_for_inference(eni_fields):
    rows = managed_sources(requester="amazon-rds")
    rows[ENIS][0].update(eni_fields)
    values = _database_facts(rows)["ledger"]["values"]
    assert values["status"] == "apparent" and values["reason"] == "unattributed"
    assert not values["interface_attributions"]


def test_policy_findings_require_active_external_analyzer_and_saved_findings():
    rows = policy_sources()
    result = fact("2.9", rows)
    (finding,) = result["rows"]
    assert finding["values"]["resource"] == "arn:aws:s3:::example-active"
    assert finding["values"]["actions"] == ("s3:GetObject",)
    assert set(finding["evidence_keys"]) == {(ANALYZERS, REGION), (FINDINGS, REGION)}
    assert not result["limitations"]
    assert not fact("2.9", rows, region_filter="us-west-2")["rows"]
    assert fact("2.9", {ANALYZERS: rows[ANALYZERS]})["limitations"][0]["kind"] == "findings_missing"
    rows[ANALYZERS][0]["type"] = "ACCOUNT_UNUSED_ACCESS"
    result = fact("2.9", rows)
    assert not result["rows"] and result["limitations"][0]["kind"] == "no_active_analyzer"
