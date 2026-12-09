"""Read ACM certificate metadata, including the commercial CloudFront region."""

from drystone.audit.certificate_archive import (
    ACM,
    CLOUDFRONT_ACM,
    CLOUDFRONT_REGION,
    FALLBACK_COLLECTOR,
    KEY_TYPES,
    REGIONAL_COLLECTOR,
    STATUSES,
    certificate_metadata,
    list_page,
)
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.collect.aws.network_connections import entry, gap
from drystone.collect.base import GLOBAL_REGION, Collector

_ACTIONS = ("acm:ListCertificates", "acm:DescribeCertificate")


def _listed(client):
    arns, seen_tokens = set(), set()
    params = {"Includes": {"keyTypes": list(KEY_TYPES)}, "CertificateStatuses": list(STATUSES)}
    while True:
        batch, token = list_page(client.list_certificates(**params))
        arns.update(batch)
        if not token:
            return sorted(arns)
        if token in seen_tokens:
            raise MalformedNetworkListing
        seen_tokens.add(token)
        params["NextToken"] = token


def _read(ctx, region):
    client = ctx.client("acm", region)
    rows = []
    for arn in _listed(client):
        try:
            row = certificate_metadata(client.describe_certificate(CertificateArn=arn))
            if row["CertificateArn"] != arn:
                raise MalformedNetworkListing
        except Exception as exc:  # noqa: BLE001 - retain the ARN and continue describing others
            status, _ = gap(exc)
            row = {"CertificateArn": arn, "DescribeStatus": status.value}
        rows.append(row)
    return rows


def _cloudfront_region(ctx):
    if ctx.partition != "aws":
        return {"Skipped": "not_in_partition"}
    if CLOUDFRONT_REGION in ctx.regions:
        return {"Skipped": "covered_by_regional_listing"}
    return _read(ctx, GLOBAL_REGION)


class CertificatesCollector(Collector):
    service = REGIONAL_COLLECTOR
    produces = {ACM: _ACTIONS}

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(ctx, region, ACM, _ACTIONS, _read, ctx, region)


class CloudFrontCertificatesCollector(Collector):
    # The runner cannot yield unconfirmed regions as regional evidence. Store
    # the extra us-east-1 capture under a stable global evidence key instead.
    service = FALLBACK_COLLECTOR
    scope = "global"
    produces = {CLOUDFRONT_ACM: _ACTIONS}

    def collect(self, ctx):
        yield entry(ctx, GLOBAL_REGION, CLOUDFRONT_ACM, _ACTIONS, _cloudfront_region, ctx)
