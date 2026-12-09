"""List DynamoDB tables independently and read their resource policies only."""

from drystone.audit.data_access_archive import (
    POLICY,
    TABLE_POLICIES_KEY,
    TABLES,
    policy_error,
    project_read,
)
from drystone.collect.aws._data_access import projected_listing
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import error_code
from drystone.core.evidence import CollectionStatus


class TableResourcePoliciesCollector(Collector):
    service = "dynamodb"
    produces = {TABLE_POLICIES_KEY: ("dynamodb:ListTables", "dynamodb:GetResourcePolicy")}

    def collect(self, ctx):
        for region in ctx.regions:
            client = ctx.client(self.service, region)
            listing = projected_listing(
                ctx,
                key=TABLE_POLICIES_KEY,
                region=region,
                service=self.service,
                operation=TABLES,
                pages=client.get_paginator("list_tables").paginate(),
            )
            if listing.status is not CollectionStatus.collected:
                yield listing
                continue
            policies = {}
            for table in dict.fromkeys(listing.data):
                arn = f"arn:{ctx.partition}:dynamodb:{region}:{ctx.account_id}:table/{table}"
                try:
                    response = client.get_resource_policy(ResourceArn=arn)
                except Exception as exc:  # noqa: BLE001 - preserve other table results
                    policies[arn] = policy_error(error_code(exc))
                else:
                    status, data = project_read(POLICY, response)
                    policies[arn] = {"status": status, **data}
            yield _build_entry(
                ctx,
                key=TABLE_POLICIES_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=policies,
                api_calls=self.produces[TABLE_POLICIES_KEY] if policies else listing.api_calls,
            )
