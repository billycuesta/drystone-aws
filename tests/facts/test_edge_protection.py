"""Edge observations distinguish configuration, missing evidence and proven restrictions."""

import pytest

from drystone.facts.exposure import ITEM_FACTS, exposure_fact
from tests.facts.test_load_balancer_exposure import ARN, load_balancer_fixture
from tests.facts.test_network_paths import GROUPS, REGION, entry, group

CF = "cloudfront/distributions"
EDGE_WAF = "wafv2/cloudfront_web_acls"
WAF = "wafv2/regional_web_acls"
REST = "apigateway/stages"
V2 = "apigatewayv2/stages"
DOMAINS = "apigateway/domain_names"
DOMAINS_V2 = "apigatewayv2/domain_names"
PREFIXES = "ec2/managed_prefix_lists"
ACL = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/edge/abcd"
STAGE = f"arn:aws:apigateway:{REGION}::/restapis/api/stages/prod"


def edge_fixture():
    return {
        **{(key, REGION): rows for key, rows in load_balancer_fixture().items()},
        (CF, "global"): [
            {
                "Id": "edge",
                "Enabled": True,
                "DomainName": "edge.cloudfront.net",
                "Aliases": ["viewer.example.test"],
                "Origins": [
                    {"Id": "app", "DomainName": "dualstack.WEB.example.test.", "Type": "custom"},
                    {"Id": "files", "DomainName": "bucket.s3.amazonaws.com", "Type": "s3"},
                    {
                        "Id": "private-files",
                        "DomainName": "private.s3.amazonaws.com",
                        "Type": "s3",
                        "OriginAccessControlId": "oac",
                    },
                    {
                        "Id": "api",
                        "DomainName": f"api.execute-api.{REGION}.amazonaws.com",
                        "Type": "custom",
                    },
                ],
                "WebACLId": ACL,
                "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.1_2016"},
            },
            {"Id": "inactive", "Enabled": False, "DomainName": "inactive.cloudfront.net"},
            {"Id": "no-waf", "Enabled": True, "DomainName": "nowaf.cloudfront.net", "WebACLId": ""},
        ],
        (EDGE_WAF, "global"): [{"Name": "edge-acl", "ARN": ACL}],
        (WAF, REGION): [
            {
                "Name": "api-acl",
                "ARN": "regional-acl",
                "ALBResources": [],
                "ALBResourcesStatus": "collected",
                "APIResources": [STAGE],
                "APIResourcesStatus": "collected",
            }
        ],
        (REST, REGION): [
            {
                "id": "api",
                "endpointConfiguration": {"types": ["REGIONAL"]},
                "Stages": [{"stageName": "prod"}],
                "StagesStatus": "collected",
            },
            {
                "id": "private",
                "endpointConfiguration": {"types": ["PRIVATE"]},
                "Stages": [{"stageName": "prod"}],
                "StagesStatus": "collected",
            },
        ],
        (V2, REGION): [
            {
                "ApiId": "http",
                "ProtocolType": "HTTP",
                "Stages": [{"StageName": "$default"}],
                "StagesStatus": "collected",
            }
        ],
        (DOMAINS, REGION): [{"domainName": "old.example.test", "securityPolicy": "TLS_1_0"}],
        (DOMAINS_V2, REGION): [
            {
                "DomainName": "new.example.test",
                "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}],
            }
        ],
        (PREFIXES, REGION): [
            {
                "PrefixListId": "pl-edge",
                "OwnerId": "AWS",
                "PrefixListName": "com.amazonaws.global.cloudfront.origin-facing",
                "AddressFamily": "IPv4",
            }
        ],
    }


def edge_fact(item, saved, region=None):
    view = {ref: (entry(ref[0], rows, region=ref[1]), "saved") for ref, rows in saved.items()}
    return exposure_fact(ITEM_FACTS[item], view, regions=(REGION,), region_filter=region)


def values(fact):
    return {
        row["values"]["resource"]: row["values"]
        for row in fact["rows"]
        if "resource" in row["values"]
    }


def test_entry_points_edge_links_and_tls_extend_saved_listener_facts():
    saved = edge_fixture()
    entry_points = values(edge_fact("2.1", saved))
    assert entry_points["edge"]["exposure"] == "apparent" and "inactive" not in entry_points
    result = edge_fact("2.10", saved)
    observed = values(result)
    assert observed["edge"]["web_acls"] == ("edge-acl",)
    assert {origin["id"]: origin["bypass"] for origin in observed["edge"]["origins"]} == {
        "app": "bypassable",
        "files": "bypassable",
        "private-files": "restricted",
        "api": "unknown",
    }
    assert observed[ARN]["cloudfront"] == ("edge",) and observed[ARN]["waf"] == "absent"
    assert observed["api/prod"]["waf"] == "associated"
    assert observed["api/prod"]["cloudfront"] == ("edge",)
    assert observed["http/$default"]["waf"] == "unsupported"
    assert "private/prod" not in observed
    assert (WAF, REGION) in next(r for r in result["rows"] if r["values"]["resource"] == ARN)[
        "evidence_keys"
    ]
    tls = values(edge_fact("2.11", saved))
    assert {
        name: tls[name]["status"] for name in (ARN, "edge", "old.example.test", "new.example.test")
    } == {
        ARN: "obsolete",
        "edge": "obsolete",
        "old.example.test": "obsolete",
        "new.example.test": "modern",
    }
    assert "edge" not in values(edge_fact("2.11", saved, REGION))
    assert set(values(edge_fact("2.11", saved, "global"))) == {"edge", "no-waf"}


@pytest.mark.parametrize(
    ("certificate", "is_default", "policy", "status"),
    [
        ({"CloudFrontDefaultCertificate": True}, True, "TLSv1", "obsolete"),
        ({"CloudFrontDefaultCertificate": True}, True, "", "unknown"),
        ({"CloudFrontDefaultCertificate": False}, False, "TLSv1", "obsolete"),
        ({"ACMCertificateArn": "custom"}, False, "TLSv1", "obsolete"),
        (
            {"CloudFrontDefaultCertificate": True, "IAMCertificateId": "custom"},
            False,
            "TLSv1",
            "obsolete",
        ),
        (
            {"CloudFrontDefaultCertificate": True, "ACMCertificateArn": "custom"},
            False,
            "TLSv1",
            "obsolete",
        ),
        ({}, False, "TLSv1", "obsolete"),
    ],
)
def test_cloudfront_default_certificate_preserves_saved_tls_status(
    certificate, is_default, policy, status
):
    saved = edge_fixture()
    saved[CF, "global"][0]["ViewerCertificate"] = dict(certificate, MinimumProtocolVersion=policy)
    edge = next(
        row
        for row in edge_fact("2.11", saved, "global")["rows"]
        if row["values"]["resource"] == "edge"
    )
    assert edge["values"]["default_certificate"] is is_default
    assert (edge["values"]["policy"], edge["values"]["status"]) == (policy, status)
    assert edge["values"]["obsolete"] == ((policy,) if status == "obsolete" else ())
    assert edge["evidence_keys"] == ((CF, "global"),)


@pytest.mark.parametrize(
    ("selector", "prefix_owner", "port", "expected"),
    [
        ({"PrefixListId": "pl-edge"}, "AWS", 443, "restricted"),
        ({"PrefixListId": "pl-edge"}, "123456789012", 443, "bypassable"),
        ({"PrefixListId": "pl-missing"}, "AWS", 443, "unknown"),
        ({"CidrIpv6": "::/0"}, "AWS", 443, "bypassable"),
        ({"CidrIpv4": "0.0.0.0/0"}, "AWS", 22, "restricted"),
    ],
)
def test_only_listener_ports_and_actual_aws_managed_prefix_lists(
    selector, prefix_owner, port, expected
):
    saved = edge_fixture()
    saved[PREFIXES, REGION][0]["OwnerId"] = prefix_owner
    saved[GROUPS, REGION] = [
        group("sgr-edge", "sg-a", False, 443, 443, PrefixListId="pl-edge"),
        group("sgr-other", "sg-b", False, port, port, **selector),
    ]
    saved["elbv2/load_balancers", REGION][0]["SecurityGroups"].append("sg-b")
    result = values(edge_fact("2.10", saved))["edge"]
    assert (
        next(origin for origin in result["origins"] if origin["id"] == "app")["bypass"] == expected
    )


def test_waf_child_gap_never_proves_absence_and_collected_empty_is_an_observation():
    saved = edge_fixture()
    saved[WAF, REGION][0]["ALBResourcesStatus"] = "access_denied"
    result = edge_fact("2.10", saved)
    assert values(result)[ARN]["waf"] == "unknown"
    assert any("regional-acl" in str(row) for row in result["coverage"])
    saved[WAF, REGION] = saved[CF, "global"] = saved[EDGE_WAF, "global"] = []
    result = edge_fact("2.10", saved)
    assert result["no_edge_controls"] and not result.get("not_applicable")
    assert values(result)[ARN]["waf"] == "absent"
