import pytest

from drystone.facts.exposure import ITEM_FACTS, exposure_fact
from tests.facts.test_network_paths import ACLS, ENIS, GROUPS, REGION, acl_rule, eni, entry, group
from tests.facts.test_network_routing import EIGWS, NATS, ROUTES, internet_fixture, route, table

ZONES = "route53/hosted_zones"
CF = "cloudfront/distributions"
BUCKETS = "inventory/s3_buckets"
ENDPOINTS = "ec2/vpc_endpoints"
V2 = "elbv2/load_balancers"
CLASSIC = "elb/load_balancers"


def egress_fixture(way="internet_gateway"):
    rows = internet_fixture(ipv6=way == "egress_only_gateway")
    if way == "nat_gateway":
        rows[ENIS][1].pop("Association")
        rows[ROUTES].append(
            table("rtb-nat", "vpc-one", "subnet-b", route("0.0.0.0/0", NatGatewayId="nat-one"))
        )
        rows[NATS] = [
            {
                "NatGatewayId": "nat-one",
                "VpcId": "vpc-one",
                "SubnetId": "subnet-a",
                "State": "available",
                "ConnectivityType": "public",
                "NatGatewayAddresses": [{"PublicIp": "198.51.100.80"}],
            }
        ]
        rows[ENIS].append(eni("nat", "10.0.1.3", "subnet-a", [], RequesterId="nat-one"))
        rows[ENIS][-1]["InterfaceType"] = "natGateway"
    if way == "egress_only_gateway":
        rows[ROUTES][0]["Routes"][-1] = route("::/0", EgressOnlyInternetGatewayId="eigw-one")
        rows[EIGWS] = [
            {
                "EgressOnlyInternetGatewayId": "eigw-one",
                "Attachments": [{"VpcId": "vpc-one", "State": "attached"}],
            }
        ]
    rows[ENDPOINTS] = [
        {
            "VpcId": "vpc-one",
            "VpcEndpointId": "vpce-files",
            "ServiceName": f"com.amazonaws.{REGION}.s3",
            "VpcEndpointType": "Gateway",
        },
        {"VpcId": "vpc-two", "VpcEndpointId": "vpce-external", "ServiceName": "external"},
    ]
    return {(key, REGION): data for key, data in rows.items()}


def dns_fixture():
    def cname(name, target):
        return {
            "Name": f"{name}.example.test.",
            "Type": "CNAME",
            "ResourceRecords": [{"Value": target}],
        }

    return {
        (ZONES, "global"): [
            {
                "Id": "/hostedzone/ZPUBLIC",
                "Name": "example.test.",
                "Config": {"PrivateZone": False},
                "RecordsStatus": "collected",
                "Records": [
                    cname("known", "EDGE.CloudFront.NET."),
                    cname("missing", "missing.cloudfront.net."),
                    cname("bucket", "bucket.s3-website-eu-west-1.amazonaws.com."),
                    cname("stale", "gone.s3-website.eu-west-1.amazonaws.com."),
                    cname("app", "dualstack.live.eu-west-1.elb.amazonaws.com."),
                    cname("lb", "old.eu-west-1.elb.amazonaws.com."),
                    cname("bean", "env.eu-west-1.elasticbeanstalk.com."),
                    cname("outside", "external.example.org."),
                    {
                        "Name": "external.example.test.",
                        "Type": "A",
                        "AliasTarget": {
                            "HostedZoneId": "ZEXTERNAL",
                            "DNSName": "other.example.test.",
                        },
                    },
                    {
                        "Name": "child.example.test.",
                        "Type": "NS",
                        "ResourceRecords": [{"Value": "ns.example.org."}],
                    },
                    {
                        "Name": "example.test.",
                        "Type": "NS",
                        "ResourceRecords": [{"Value": "ns.example.test."}],
                    },
                ],
            },
            {
                "Id": "/hostedzone/ZPRIVATE",
                "Name": "private.test.",
                "Config": {"PrivateZone": True},
                "RecordsStatus": "access_denied",
            },
        ],
        (CF, "global"): [{"DomainName": "edge.cloudfront.net"}],
        (BUCKETS, "global"): {"count": 1, "resources": [{"Name": "bucket"}]},
        (V2, REGION): [{"DNSName": "live.eu-west-1.elb.amazonaws.com"}],
        (CLASSIC, REGION): [],
    }


def fact(item, saved, region=None):
    view = {ref: (entry(ref[0], rows, region=ref[1]), "saved") for ref, rows in saved.items()}
    return exposure_fact(ITEM_FACTS[item], view, regions=(REGION,), region_filter=region)


@pytest.mark.parametrize("way", ["internet_gateway", "egress_only_gateway", "nat_gateway"])
def test_egress_reuses_network_paths_and_phase_3_observations(way):
    saved = egress_fixture(way)
    observed = fact("2.13", saved)
    rows = {r["values"]["resource"]: r for r in observed["rows"]}
    assert set(rows) == {"i-a", "i-b"}
    b = rows["i-b"]["values"]
    assert b["verdict"] == "reachable"
    assert way in {path["way"] for path in b["paths"]}
    assert b["allowed"] == (("tcp", ((80, 90),)),)
    assert b["groups"] == (("sg-b", "broad"),)
    assert b["endpoints"][0]["endpoint"] == "vpce-files"
    assert (ENDPOINTS, REGION) in rows["i-b"]["evidence_keys"]
    assert (ROUTES, REGION) in rows["i-b"]["evidence_keys"]
    assert not fact("2.13", saved, "global")["rows"]
    saved[GROUPS, REGION] = None
    assert any(r["values"]["verdict"] == "unknown" for r in fact("2.13", saved)["rows"])


def test_dns_candidates_require_saved_comparison_and_never_assert_ownership():
    saved = dns_fixture()
    result = fact("2.14", saved, "global")
    rows = {r["values"]["name"].split(".")[0]: r for r in result["rows"]}
    assert {key: r["values"]["status"] for key, r in rows.items()} == {
        "known": "matched",
        "missing": "candidate",
        "bucket": "matched",
        "stale": "candidate",
        "app": "matched",
        "lb": "candidate",
        "bean": "not_verifiable",
        "outside": "not_visible",
        "external": "not_visible",
        "child": "delegation_review",
    }
    assert (CF, "global") in rows["missing"]["evidence_keys"]
    assert (V2, REGION) in rows["app"]["evidence_keys"]
    assert any("ZPRIVATE" in str(row) for row in result["coverage"])
    assert not fact("2.14", saved, REGION)["rows"]
    saved[CF, "global"] = None
    rows = {r["values"]["name"].split(".")[0]: r for r in fact("2.14", saved)["rows"]}
    assert rows["missing"]["values"]["status"] == "not_verifiable"


def test_dual_stack_routes_keep_ports_on_their_own_address_family():
    saved = egress_fixture("egress_only_gateway")
    ipv4 = egress_fixture()
    saved[ENIS, REGION][1].update(
        PrivateIpAddress="10.0.2.1", Association={"PublicIp": "198.51.100.42"}
    )
    saved[ROUTES, REGION][0]["Routes"].append(ipv4[ROUTES, REGION][0]["Routes"][-1])
    saved["ec2/internet_gateways", REGION] = ipv4["ec2/internet_gateways", REGION]
    saved[ACLS, REGION][1]["Entries"].extend([acl_rule(100, False), acl_rule(100, True)])
    saved[GROUPS, REGION].append(group("sgr-v4", "sg-b", True, 443, 443, CidrIpv4="0.0.0.0/0"))
    observed = next(
        row["values"] for row in fact("2.13", saved)["rows"] if row["values"]["resource"] == "i-b"
    )
    assert {p["way"]: p["allowed"] for p in observed["paths"]} == {
        "internet_gateway": (("tcp", ((443, 443),)),),
        "egress_only_gateway": (("tcp", ((80, 90),)),),
    }


def test_dns_delegation_and_literal_address_comparisons_are_offline():
    saved = dns_fixture()
    zones = saved[ZONES, "global"]
    records = zones[0]["Records"]
    zones.append(
        {
            "Id": "/hostedzone/ZCHILD",
            "Name": "child.example.test.",
            "Config": {"PrivateZone": False},
            "RecordsStatus": "collected",
            "Records": [next(row for row in records if row["Name"] == "child.example.test.")],
        }
    )
    records.extend(
        {"Name": f"{name}.example.test.", "Type": kind, "ResourceRecords": [{"Value": target}]}
        for name, kind, target in (
            ("outside-region", "CNAME", "name.us-east-1.elb.amazonaws.com."),
            ("known-ip", "CNAME", "8.8.8.8."),
            ("unverifiable-ip", "CNAME", "1.1.1.1."),
            ("ordinary-address", "A", "1.2.3.4"),
        )
    )
    saved["inventory/ec2_addresses", REGION] = {"count": 1, "resources": [{"PublicIp": "8.8.8.8"}]}
    result = fact("2.14", saved, "global")
    observed = {r["values"]["name"].split(".")[0]: r["values"]["status"] for r in result["rows"]}
    assert observed["child"] == "matched"
    assert observed["outside-region"] == "not_visible"
    assert observed["known-ip"] == "matched"
    assert observed["unverifiable-ip"] == "not_verifiable"
    assert "ordinary-address" not in observed
