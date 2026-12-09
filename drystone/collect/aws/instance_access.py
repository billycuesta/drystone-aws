"""Read SSM node information and EC2 key pair metadata, without opening sessions."""

from drystone.audit.instance_access_archive import (
    COLLECTOR,
    DESCRIBE_KEYS,
    INSTANCE_INFO,
    KEY_PAIRS,
    MANAGED,
    identifier,
    project_page,
)
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.collect.aws.network_connections import entry
from drystone.collect.base import Collector


def _listing(operation, pages):
    seen, tokens, rows = set(), set(), []
    field = identifier(operation)
    for page in pages:
        for row in project_page(operation, page):
            value = row[field]
            if value in seen:
                raise MalformedNetworkListing
            seen.add(value)
            rows.append(row)
        if token := page.get("NextToken"):
            if token in tokens:
                raise MalformedNetworkListing
            tokens.add(token)
    return rows


def _managed(ctx, region):
    client = ctx.client("ssm", region)
    return _listing(
        INSTANCE_INFO,
        client.get_paginator("describe_instance_information").paginate(
            Filters=[{"Key": "ResourceType", "Values": ["EC2Instance"]}]
        ),
    )


def _key_pairs(ctx, region):
    # The EC2 operation has no pagination parameters; the result is one listing.
    client = ctx.client("ec2", region)
    return _listing(DESCRIBE_KEYS, (client.describe_key_pairs(IncludePublicKey=False),))


class InstanceAccessCollector(Collector):
    service = COLLECTOR
    produces = {
        MANAGED: ("ssm:DescribeInstanceInformation",),
        KEY_PAIRS: ("ec2:DescribeKeyPairs",),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(ctx, region, MANAGED, self.produces[MANAGED], _managed, ctx, region)
            yield entry(ctx, region, KEY_PAIRS, self.produces[KEY_PAIRS], _key_pairs, ctx, region)
