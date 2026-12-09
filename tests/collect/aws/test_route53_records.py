"""Route 53 collection projects both parsed evidence and per-call archives."""

import gzip
from functools import partial
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest

from drystone.collect.aws import default_collectors
from drystone.collect.base import CollectionContext
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _saved
from tests.collect.aws.test_public_storage import response
from tests.collect.aws.test_s3_destinations import ACCOUNT, EAST, WEST
from tests.facts.test_egress_dns import ZONES


@pytest.mark.parametrize("failure", [None, "zones", "records"])
def test_global_route53_pages_gaps_and_archive_allowlist(tmp_path, failure):
    seen = []
    collectors = [c for c in default_collectors() if ZONES in c.produces]
    assert len(collectors) == 1

    def reply(request, **_):
        url = urlsplit(request.url)
        q = parse_qs(url.query)
        seen.append((url.path, q))
        if url.path.endswith("/hostedzone"):
            second = bool(q)
            if second:
                assert q == {"marker": ["next-zone"]}
                if failure == "zones":
                    return response(request, "<Error><Code>AccessDenied</Code></Error>", 403)
            marker = "" if second else "<NextMarker>next-zone</NextMarker>"
            return response(
                request,
                f"""<ListHostedZonesResponse>
                <HostedZones><HostedZone><Id>/hostedzone/Z{2 if second else 1}</Id>
                <Name>{"private" if second else "public"}.example.test.</Name>
                <CallerReference>not-saved-zone-ref</CallerReference>
                <Config><PrivateZone>{str(second).lower()}</PrivateZone>
                <Comment>not-saved-comment</Comment></Config></HostedZone></HostedZones>
                <IsTruncated>{str(not second).lower()}</IsTruncated>{marker}
                </ListHostedZonesResponse>""",
            )
        first_zone = "/Z1/" in url.path
        assert first_zone or "/Z2/" in url.path
        if not first_zone:
            assert not q
            body = ""
        elif q:
            assert q == {
                "name": ["not-saved-next-txt.test."],
                "type": ["TXT"],
                "identifier": ["not-saved-identifier"],
            }
            if failure == "records":
                return response(
                    request,
                    "<Error><Code>AccessDenied</Code><Message>not-saved-error</Message></Error>",
                    403,
                )
            body = """<ResourceRecordSet><Name>other.example.test.</Name><Type>CNAME</Type>
                <SetIdentifier>not-saved-identifier</SetIdentifier><ResourceRecords>
                <ResourceRecord><Value>target.example.test.</Value></ResourceRecord>
                </ResourceRecords></ResourceRecordSet>"""
        else:
            body = """<ResourceRecordSet><Name>edge.example.test.</Name><Type>A</Type>
                <AliasTarget><HostedZoneId>ZEDGE</HostedZoneId><DNSName>edge.cloudfront.net.</DNSName>
                <EvaluateTargetHealth>false</EvaluateTargetHealth></AliasTarget></ResourceRecordSet>
                <ResourceRecordSet><Name>child.example.test.</Name><Type>NS</Type><ResourceRecords>
                <ResourceRecord><Value>ns.example.test.</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
                <ResourceRecordSet><Name>not-saved-txt.test.</Name><Type>TXT</Type><ResourceRecords>
                <ResourceRecord><Value>not-saved-token</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
                <ResourceRecordSet><Name>not-saved-address.test.</Name><Type>A</Type><ResourceRecords>
                <ResourceRecord><Value>203.0.113.31</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
                <ResourceRecordSet><Name>not-saved-mx.test.</Name><Type>MX</Type><ResourceRecords>
                <ResourceRecord><Value>10 not-saved-mail.test.</Value></ResourceRecord>
                </ResourceRecords></ResourceRecordSet>"""
        more = first_zone and not q
        tokens = (
            "<NextRecordName>not-saved-next-txt.test.</NextRecordName>"
            "<NextRecordType>TXT</NextRecordType>"
            "<NextRecordIdentifier>not-saved-identifier</NextRecordIdentifier>"
            if more
            else ""
        )
        return response(
            request,
            f"""<ListResourceRecordSetsResponse>
            <ResourceRecordSets>{body}</ResourceRecordSets>
            <IsTruncated>{str(more).lower()}</IsTruncated>{tokens}</ListResourceRecordSetsResponse>""",
        )

    session = boto3.Session(aws_access_key_id="stub", aws_secret_access_key="stub")
    clients = []

    class StubSession:
        def client(self, *, service_name, region_name, **kwargs):
            clients.append(service_name)
            client = session.client(service_name, region_name=region_name, **kwargs)
            client.meta.events.register("before-send", partial(reply))
            return client

    ctx = CollectionContext(StubSession(), ACCOUNT, regions=(EAST, WEST))
    result = take_snapshot(tmp_path, ctx, collectors=collectors)
    root = tmp_path / "snapshots" / result.name
    saved = _saved(root, ZONES, "global")
    assert clients == ["route53"]
    assert len(seen) == (2 if failure == "zones" else 5)
    if failure == "zones":
        assert saved["status"] == "access_denied" and saved["data"] is None
    else:
        public, private = saved["data"]
        assert public["Config"] == {"PrivateZone": False}
        assert private["Config"] == {"PrivateZone": True} and private["Records"] == []
        if failure == "records":
            assert public["RecordsStatus"] == "access_denied" and "Records" not in public
        else:
            first, ns, cname = public["Records"]
            assert first == {
                "Name": "edge.example.test.",
                "Type": "A",
                "AliasTarget": {"HostedZoneId": "ZEDGE", "DNSName": "edge.cloudfront.net."},
            }
            assert ns["ResourceRecords"] == [{"Value": "ns.example.test."}]
            assert cname["ResourceRecords"] == [{"Value": "target.example.test."}]
    archives = list(root.rglob("*.json.gz"))
    assert len(archives) == len(seen)
    for path in [*archives, *root.rglob("*.json"), *root.rglob("*.jsonl")]:
        content = (
            gzip.decompress(path.read_bytes()).decode()
            if path.suffix == ".gz"
            else path.read_text()
        )
        assert all(
            value not in content
            for value in ("not-saved-", '"TXT"', '"MX"', "203.0.113.31", "EvaluateTargetHealth")
        ), path
