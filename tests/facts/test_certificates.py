"""Certificate findings and usage are derived from saved evidence only."""

from datetime import datetime

import pytest

from drystone.facts.exposure import ITEM_FACTS, exposure_fact
from tests.facts.test_edge_protection import CF, DOMAINS, DOMAINS_V2
from tests.facts.test_network_paths import REGION, entry

KEY = "acm/certificates"
CLOUDFRONT_REGION = "acm/cloudfront_region_certificates"
FALLBACK_REF = (CLOUDFRONT_REGION, "global")
EAST = "us-east-1"
V2 = "elbv2/load_balancers"
CLASSIC = "elb/load_balancers"


def cert(name, *, region=REGION, expiry="2025-01-31T00:00:00Z", **fields):
    return {
        "CertificateArn": f"arn:aws:acm:{region}:123456789012:certificate/{name}",
        "DomainName": f"{name}.example.test",
        "SubjectAlternativeNames": ["*.example.test", f"{name}.example.test"],
        "Type": "IMPORTED",
        "Status": "ISSUED",
        "NotAfter": expiry,
        "InUseBy": [],
        "KeyAlgorithm": "RSA_1024",
        "RenewalEligibility": "INELIGIBLE",
        **fields,
    }


def arn(row):
    return row["CertificateArn"]


def facts(saved, *, region_filter=None, at=None):
    view = {ref: (entry(ref[0], rows, region=ref[1]), "saved") for ref, rows in saved.items()}
    if at is not None:
        view = {ref: (e.model_copy(update={"collected_at": at}), s) for ref, (e, s) in view.items()}
    return exposure_fact(ITEM_FACTS["2.12"], view, regions=(REGION,), region_filter=region_filter)


def test_expiry_boundaries_replay_and_reference_sources():
    old = cert("old", expiry="2024-12-31T23:59:59Z", InUseBy=["acm-resource"])
    due = cert("due")
    later = cert("later", expiry="2025-01-31T00:00:01Z", KeyAlgorithm="EC_secp521r1")
    viewer = cert("viewer", region=EAST, expiry="2025-01-01T00:00:00Z", Type="AMAZON_ISSUED")
    saved = {
        (KEY, REGION): [later, due, old],
        FALLBACK_REF: [viewer],
        (V2, REGION): [
            {
                "LoadBalancerArn": "lb",
                "ListenersStatus": "collected",
                "Listeners": [
                    {
                        "ListenerArn": "listener-v2",
                        "ListenerCertificates": [{"CertificateArn": arn(due)}],
                    }
                ],
            }
        ],
        (CLASSIC, REGION): [
            {
                "LoadBalancerName": "classic",
                "ListenerDescriptions": [
                    {"Listener": {"LoadBalancerPort": 443, "SSLCertificateId": arn(due)}}
                ],
            }
        ],
        (CF, "global"): [
            {"Id": "distribution", "ViewerCertificate": {"ACMCertificateArn": arn(viewer)}}
        ],
        (DOMAINS, REGION): [
            {
                "domainName": "rest.example.test",
                "certificateArn": arn(viewer),
                "regionalCertificateArn": arn(due),
            }
        ],
        (DOMAINS_V2, REGION): [
            {
                "DomainName": "http.example.test",
                "DomainNameConfigurations": [{"CertificateArn": arn(due)}],
            }
        ],
    }
    result = facts(saved)
    rows = {r["values"]["domain"]: r for r in result["rows"]}
    assert set(rows) == {r["DomainName"] for r in (old, due, later, viewer)}
    old_v, due_v, later_v, viewer_v = (
        rows[r["DomainName"]]["values"] for r in (old, due, later, viewer)
    )
    assert [v["expiry"] for v in (old_v, due_v, later_v, viewer_v)] == [
        "expired",
        "expiring",
        "valid",
        "expiring",
    ]
    assert old_v["in_use"] and old_v["usage"] == ((KEY, ("acm-resource",)),)
    assert {s for s, _ in due_v["usage"]} == {V2, CLASSIC, DOMAINS, DOMAINS_V2}
    assert due_v["weak_rsa"] and due_v["key_bits"] == 1024
    assert not later_v["in_use"] and later_v["key_bits"] == 521 and not later_v["weak_rsa"]
    assert viewer_v["wildcards"] == ("*.example.test",)
    (filtered,) = facts(saved, region_filter=EAST)["rows"]
    assert filtered == rows[viewer["DomainName"]]
    assert set(filtered["evidence_keys"]) == {FALLBACK_REF, (CF, "global"), (DOMAINS, REGION)}
    changed = facts(saved, at=datetime.fromisoformat("2025-01-02T00:00:00Z"))
    assert changed["counts"]["expired"] == 2
    saved[KEY, REGION].reverse()
    assert facts(saved) == result


@pytest.mark.parametrize(
    "east", [None, [{}], [{"CertificateArn": arn(cert("gap")), "DescribeStatus": "access_denied"}]]
)
def test_not_applicable_requires_successful_empty_listings_everywhere(east):
    empty = {(KEY, REGION): [], FALLBACK_REF: []}
    assert facts(empty)["not_applicable"]["evidence_keys"] == ((KEY, REGION), FALLBACK_REF)
    assert not facts(empty, region_filter=EAST)["not_applicable"]
    if east is None:
        del empty[FALLBACK_REF]
    else:
        empty[FALLBACK_REF] = east
    result = facts(empty)
    assert not result["not_applicable"]
    assert any(r["region"] == EAST for r in result["coverage"])
