"""Item 3.5 calculates reachability only for resources named by the auditor."""

from drystone.facts.phase_facts import run_fact
from drystone.phases.loader import get_phase
from tests.facts.test_network_paths import ENIS, eni, fixture, group
from tests.facts.test_segmentation import REGION, reviewed
from tests.facts.test_tables import entry

FACT = "drystone.facts.segmentation_sensitive:effective_segmentation"
ARN = "arn:aws:rds:us-east-1:123456789012:db:ledger"


def sensitive_topology():
    rows = fixture()
    destination = rows[ENIS][1]
    del destination["Attachment"]
    destination["RequesterId"] = ARN
    rows[ENIS].extend(
        [
            eni("blocked", "10.0.1.3", "subnet-a", ["sg-unused"], Attachment={"InstanceId": "i-a"}),
            eni("unknown", "10.0.1.4", "subnet-a", [], Attachment={"InstanceId": "i-a"}),
            eni("nat", "10.0.1.5", "subnet-a", [], InterfaceType="nat_gateway"),
            eni("orphan", "10.0.1.6", "subnet-a", ["sg-a"]),
            eni("other", "10.0.1.7", "subnet-a", ["sg-a"], VpcId="vpc-other"),
        ]
    )
    return rows


def test_proposals_are_not_calculated_and_have_a_cited_reason():
    rows = sensitive_topology()
    fact = reviewed(FACT, rows)
    assert fact["counts"] == {"sensitive_candidate": 1}
    (row,) = fact["rows"]
    assert (row["kind"], row["region"], row["vpc"]) == ("sensitive_candidate", REGION, "vpc-one")
    assert row["values"]["requester"] == ARN
    assert row["values"]["interface_type"] == "interface"
    assert (ENIS, REGION) in row["evidence_keys"]
    assert reviewed(FACT, rows, resources=[]) == fact
    assert reviewed(FACT, rows, vpc_filter="vpc-other")["rows"] == []


def test_named_resources_use_all_interfaces_with_blocks_ports_and_unknowns():
    rows = sensitive_topology()
    fact = reviewed(FACT, rows, resources=[ARN, "not-found"])
    groups = {
        r["values"]["source"]: r["values"] for r in fact["rows"] if r["kind"] == "sensitive_group"
    }
    assert set(groups) == {"i-a", "eni-orphan"}
    assert groups["eni-orphan"]["verdict"] == "reachable"
    assert groups["i-a"]["verdict"] == "unknown"
    assert groups["i-a"]["allowed"] == [{"protocol": "tcp", "ports": [[85, 90]]}]
    lines = [r for r in fact["rows"] if r["kind"] == "sensitive_unknown"]
    assert any(r["values"]["source_eni"] == "eni-unknown" for r in lines)
    assert any(
        r["values"]["layer"] == "source_sg" for r in fact["rows"] if r["kind"] == "sensitive_block"
    )
    assert any(
        r["values"]["selector"] == "not-found"
        for r in fact["rows"]
        if r["kind"] == "sensitive_unresolved"
    )
    for key in (ENIS, "ec2/security_group_rules"):
        assert any((key, REGION) in row["evidence_keys"] for row in fact["rows"])
    rows[ENIS].reverse()
    assert fact == reviewed(FACT, rows, resources=["not-found", ARN])


def test_ambiguous_names_and_explicit_addition_are_not_guessed():
    rows = sensitive_topology()
    rows[ENIS].append(
        eni(
            "duplicate",
            "10.0.2.2",
            "subnet-b",
            ["sg-b"],
            RequesterId=ARN.replace("123456789012", "111111111111"),
        )
    )
    result = reviewed(FACT, rows, resources=["ledger"])
    assert result["counts"] == {"sensitive_ambiguous": 2}
    assert {r["values"]["interface"] for r in result["rows"]} == {"eni-bbb", "eni-duplicate"}
    result = reviewed(FACT, rows, resources=["eni-bbb"])
    assert result["counts"]["sensitive_group"] == 3


def test_same_account_active_peering_defines_extra_sources():
    rows = sensitive_topology()
    peers = "ec2/vpc_peering_connections"
    rows[ENIS].extend(
        [
            eni(n, ip, "subnet-peer", ["sg-a"], VpcId=f"vpc-{n}")
            for n, ip in [("peer", "10.1.0.1"), ("foreign", "10.2.0.1"), ("deleted", "10.3.0.1")]
        ]
    )
    rows[peers] = [
        {
            "VpcPeeringConnectionId": f"pcx-{name}",
            "Status": {"Code": state},
            "RequesterVpcInfo": {"OwnerId": "123456789012", "VpcId": "vpc-one"},
            "AccepterVpcInfo": {"OwnerId": owner, "VpcId": f"vpc-{name}"},
        }
        for name, state, owner in [
            ("peer", "active", "123456789012"),
            ("foreign", "active", "999999999999"),
            ("deleted", "deleted", "123456789012"),
        ]
    ]
    result = reviewed(FACT, rows, resources=[ARN], vpc_filter="vpc-one", account_id="123456789012")
    groups = {r["values"]["source"]: r for r in result["rows"] if r["kind"] == "sensitive_group"}
    assert set(groups) == {"i-a", "eni-orphan", "eni-peer"}
    assert (peers, REGION) in groups["eni-peer"]["evidence_keys"]


def test_target_region_filter_keeps_sources_from_confirmed_peered_regions():
    peer_region = "us-west-2"
    peer_key = "ec2/vpc_peering_connections"
    rows = sensitive_topology()
    rows[peer_key] = [
        {
            "VpcPeeringConnectionId": "pcx-regional",
            "Status": {"Code": "active"},
            "RequesterVpcInfo": {"Region": REGION, "VpcId": "vpc-one", "OwnerId": "123456789012"},
            "AccepterVpcInfo": {
                "Region": peer_region,
                "VpcId": "vpc-remote",
                "OwnerId": "123456789012",
            },
        }
    ]
    view = {(key, REGION): (entry(key, REGION, value), "saved") for key, value in rows.items()}
    remote = eni("remote", "10.1.0.2", "subnet-remote", ["sg-a"], VpcId="vpc-remote")
    view[ENIS, peer_region] = (entry(ENIS, peer_region, [remote]), "saved")
    result = run_fact(
        FACT,
        get_phase("phase-3"),
        view,
        regions=(REGION, peer_region),
        region_filter=REGION,
        resources=[ARN],
    )
    (group,) = [
        row
        for row in result["rows"]
        if row["kind"] == "sensitive_group" and row["values"]["source"] == "eni-remote"
    ]
    assert group["values"]["source_region"] == peer_region
    assert group["values"]["verdict"] == "unknown"
    assert {(ENIS, peer_region), (peer_key, REGION)} <= set(group["evidence_keys"])


def test_inventory_and_lambda_config_support_candidate_attribution():
    rows = sensitive_topology()
    inventory_key = "inventory/rds_instances"
    lambda_key = "lambda/network_configurations"
    rows[inventory_key] = {"resources": [{"DBInstanceIdentifier": "ledger"}]}
    rows[lambda_key] = [
        {
            "FunctionName": "worker",
            "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:worker",
            "VpcConfig": {
                "VpcId": "vpc-one",
                "SubnetIds": ["subnet-a"],
                "SecurityGroupIds": ["sg-a"],
            },
        }
    ]
    rows[ENIS].append(eni("lambda", "10.0.1.8", "subnet-a", ["sg-a"], InterfaceType="lambda"))
    fact = reviewed(FACT, rows)
    proposals = {row["values"]["resource"]: row for row in fact["rows"]}
    assert proposals["ledger"]["values"]["category"] == "rds_instance"
    assert (inventory_key, REGION) in proposals["ledger"]["evidence_keys"]
    assert proposals["worker"]["values"]["interface"] == "eni-lambda"
    assert (lambda_key, REGION) in proposals["worker"]["evidence_keys"]


def test_two_destination_interfaces_are_both_evaluated():
    rows = sensitive_topology()
    rows[ENIS].append(eni("second", "10.0.2.2", "subnet-b", ["sg-second"], RequesterId=ARN))
    rows["ec2/security_group_rules"].append(
        group("sgr-second", "sg-second", False, 86, 88, CidrIpv4="10.0.0.0/16")
    )
    result = reviewed(FACT, rows, resources=[ARN])
    assert {
        r["values"]["destination_eni"] for r in result["rows"] if r["kind"] == "sensitive_unknown"
    } == {"eni-bbb", "eni-second"}
