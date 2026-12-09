from types import SimpleNamespace

from drystone.collect.aws.edge import CF, GlobalEdgeCollector
from drystone.collect.base import CollectionContext, CollectionStatus


def test_collect_cloudfront_default_certificate_flag():
    certificates = [
        {"MinimumProtocolVersion": "TLSv1", "CloudFrontDefaultCertificate": True},
        {"MinimumProtocolVersion": "TLSv1.2_2021", "CloudFrontDefaultCertificate": False},
        {"MinimumProtocolVersion": "TLSv1.2_2021"},
    ]
    client = SimpleNamespace(
        list_distributions=lambda: {
            "DistributionList": {
                "IsTruncated": False,
                "Quantity": len(certificates),
                "Items": [
                    {
                        "Id": f"distribution-{index}",
                        "DomainName": f"distribution-{index}.cloudfront.net",
                        "Enabled": True,
                        "Aliases": {"Quantity": 0},
                        "Origins": {"Quantity": 0},
                        "ViewerCertificate": dict(cert, Certificate="not-allowlisted"),
                    }
                    for index, cert in enumerate(certificates)
                ],
            }
        },
    )
    ctx = CollectionContext(SimpleNamespace(client=lambda **_: client), "123456789012")
    result = next(GlobalEdgeCollector().collect(ctx))
    assert (result.key, result.region, result.status) == (CF, "global", CollectionStatus.collected)
    assert [row["ViewerCertificate"] for row in result.data] == certificates
