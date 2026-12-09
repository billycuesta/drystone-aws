from tests.facts.test_exposure import fact
from tests.facts.test_managed_exposure import ANALYZER, ANALYZERS, FINDINGS, REGION


def test_active_findings_from_multiple_analyzers_on_one_resource_keep_their_provenance():
    organization = ANALYZER.replace("/external", "/organization")
    resource = "arn:aws:s3:::example-shared"
    summary = {
        "resource": resource,
        "resourceType": "AWS::S3::Bucket",
        "resourceOwnerAccount": "123456789012",
        "updatedAt": "2026-03-01T00:00:00Z",
        "status": "ACTIVE",
        "action": ["s3:GetObject"],
    }
    rows = {
        ANALYZERS: [
            {"arn": ANALYZER, "type": "ACCOUNT", "status": "ACTIVE"},
            {"arn": organization, "type": "ORGANIZATION", "status": "ACTIVE"},
        ],
        FINDINGS: [
            {
                **summary,
                "id": "partner",
                "analyzerArn": organization,
                "principal": {"AWS": "987654321098"},
                "isPublic": False,
            },
            {
                **summary,
                "id": "public",
                "analyzerArn": ANALYZER,
                "principal": {"AWS": "*"},
                "isPublic": True,
            },
        ],
    }
    result = fact("2.9", rows)
    assert result["counts"] == {"resources": 1, "findings": 2}
    public, partner = result["rows"]
    assert (public["values"]["analyzer"], public["values"]["status"]) == (ANALYZER, "public")
    assert (partner["values"]["analyzer"], partner["values"]["status"]) == (
        organization,
        "external",
    )
    for row in result["rows"]:
        assert row["values"]["resource"] == resource
        assert set(row["evidence_keys"]) == {(ANALYZERS, REGION), (FINDINGS, REGION)}
    assert not result["limitations"]
    rows[FINDINGS] = []
    assert not fact("2.9", rows)["limitations"]
    del rows[FINDINGS]
    (gap,) = fact("2.9", rows)["limitations"]
    assert gap["kind"] == "findings_missing"
