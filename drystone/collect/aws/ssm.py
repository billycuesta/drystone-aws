"""Collect regional Parameter Store metadata, never parameter values."""

from drystone.audit.data_access_archive import PARAMETERS, PARAMETERS_KEY
from drystone.collect.aws._data_access import projected_listing
from drystone.collect.base import Collector


class ParameterMetadataCollector(Collector):
    service = "ssm"
    produces = {PARAMETERS_KEY: ("ssm:DescribeParameters",)}

    def collect(self, ctx):
        for region in ctx.regions:
            client = ctx.client(self.service, region)
            yield projected_listing(
                ctx,
                key=PARAMETERS_KEY,
                region=region,
                service=self.service,
                operation=PARAMETERS,
                pages=client.get_paginator("describe_parameters").paginate(),
            )
