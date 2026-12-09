"""Exercise ACM pagination and on-disk allowlists without AWS calls."""

import gzip
import json
from functools import partial

import boto3
import pytest
from botocore.session import get_session

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_public_storage import response
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST

KEY = "acm/certificates"
CLOUDFRONT_REGION = "acm/cloudfront_region_certificates"
ARN = f"arn:aws:acm:{WEST}:{ACCOUNT}:certificate/"


@pytest.mark.parametrize(
    ("failure", "regions"),
    [(None, (WEST,)), (None, (WEST, EAST)), ("list", (WEST,)), ("describe", (WEST,))],
)
def test_metadata_only_with_all_filters_and_gap_coverage(tmp_path, failure, regions):
    seen = []
    model = get_session().get_service_model("acm")
    collectors = [c for c in default_collectors() if {KEY, CLOUDFRONT_REGION} & c.produces.keys()]
    assert {key for c in collectors for key in c.produces} == {KEY, CLOUDFRONT_REGION}
    denied = '{"__type":"AccessDeniedException","message":"error-secret-value"}'
    metadata = {
        "CertificateArn": ARN + "one",
        "DomainName": "example.test",
        "SubjectAlternativeNames": ["*.example.test"],
        "Type": "IMPORTED",
        "Status": "ISSUED",
        "NotBefore": 1735689600,
        "NotAfter": 1767225600,
        "InUseBy": ["resource"],
        "KeyAlgorithm": "EC_secp521r1",
        "RenewalEligibility": "INELIGIBLE",
    }
    private_material = {
        "Certificate": "certificate-secret-value",
        "CertificateChain": "chain-secret-value",
        "PrivateKey": "key-secret-value",
        "Subject": "subject-secret-value",
        "RenewalSummary": {"RenewalStatus": "PENDING_AUTO_RENEWAL"},
    }

    def reply(region, request, **_):
        op = request.headers["X-Amz-Target"].decode().rsplit(".", 1)[-1]
        payload = json.loads(request.body)
        seen.append((region, op, payload))
        if op == "ListCertificates":
            assert set(payload["Includes"]["keyTypes"]) == set(model.shape_for("KeyAlgorithm").enum)
            assert set(payload["CertificateStatuses"]) == set(
                model.shape_for("CertificateStatus").enum
            )
            if region == EAST:
                body = {"CertificateSummaryList": []}
            elif "NextToken" in payload:
                assert payload["NextToken"] == "next"
                if failure == "list":
                    return response(request, denied, 403)
                body = {"CertificateSummaryList": [{"CertificateArn": ARN + "two"}]}
            else:
                body = {
                    "CertificateSummaryList": [dict(metadata, **private_material)],
                    "NextToken": "next",
                }
        else:
            assert op == "DescribeCertificate" and region == WEST
            arn = payload["CertificateArn"]
            if arn == ARN + "two" and failure == "describe":
                return response(request, denied, 403)
            body = {"Certificate": dict(metadata, **private_material)}
            body["Certificate"]["CertificateArn"] = arn
        return response(
            request,
            json.dumps(
                dict(body, **{k: v for k, v in private_material.items() if k != "Certificate"})
            ),
        )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")

    def inject_unmodeled_fields(parsed, **_):
        # Botocore drops unknown wire fields before the raw recorder sees them.
        # Reinsert them here to exercise the collector's own archive allowlist.
        if "Certificate" in parsed:
            parsed["Certificate"].update(private_material)
        for summary in parsed.get("CertificateSummaryList", ()):
            summary.update(private_material)

    class StubSession:
        def client(self, *, service_name, region_name, **kwargs):
            assert service_name == "acm" and region_name in (WEST, EAST)
            client = session.client(service_name, region_name=region_name, **kwargs)
            client.meta.events.register("before-send", partial(reply, region_name))
            for op in ("DescribeCertificate", "ListCertificates"):
                service = client.meta.service_model.service_id.hyphenize()
                client.meta.events.register(f"after-call.{service}.{op}", inject_unmodeled_fields)
            return client

    ctx = CollectionContext(StubSession(), ACCOUNT, regions=regions)
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    fallback = _saved(root, CLOUDFRONT_REGION, "global")["data"]
    if EAST in regions:
        assert fallback == {"Skipped": "covered_by_regional_listing"}
        assert _saved(root, KEY, EAST)["data"] == []
    else:
        assert fallback == []
    assert [r[:2] for r in seen].count((EAST, "ListCertificates")) == 1
    assert [r[:2] for r in seen].count((WEST, "ListCertificates")) == 2
    saved = _saved(root, KEY, WEST)
    if failure == "list":
        assert saved["status"] == "access_denied" and saved["data"] is None
    else:
        first, second = saved["data"]
        assert first.keys() == metadata.keys()
        assert first["NotAfter"].startswith("2026-01-01T00:00:00")
        assert first["SubjectAlternativeNames"] == ["*.example.test"]
        assert second["CertificateArn"] == ARN + "two"
        if failure == "describe":
            assert second == {"CertificateArn": ARN + "two", "DescribeStatus": "access_denied"}
        else:
            assert second.keys() == metadata.keys()
    archives = list(root.rglob("*.json.gz"))
    assert len(archives) == len(seen)
    if failure != "list":
        sample = next((root / "raw" / "acm" / "DescribeCertificate").glob("*-0001.json.gz"))
        assert (
            json.loads(gzip.decompress(sample.read_bytes()))["response"]["Certificate"].keys()
            == metadata.keys()
        )
    for path in [*archives, *root.rglob("*.json"), *root.rglob("*.jsonl")]:
        content = (
            gzip.decompress(path.read_bytes()).decode()
            if path.suffix == ".gz"
            else path.read_text()
        )
        for forbidden in (
            "secret-value",
            '"CertificateChain"',
            '"PrivateKey"',
            '"Subject"',
            '"RenewalSummary"',
        ):
            assert forbidden not in content, path
