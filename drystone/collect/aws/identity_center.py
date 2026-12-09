"""Collect only IAM Identity Center instances visible to the snapshot caller."""

from collections.abc import Iterable

from drystone.collect.base import (
    GLOBAL_REGION,
    CollectionContext,
    Collector,
    collect_paginated_multi,
)
from drystone.collect.session import resolve_region
from drystone.core.evidence import EvidenceEntry

_KEY = "sso/instances"


class IdentityCenterCollector(Collector):
    service = "sso-admin"
    scope = "global"
    produces = {_KEY: ("sso:ListInstances",)}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        # The snapshot key is global, but the API only lists what this caller can
        # see at the queried endpoint. Record the endpoint even for an empty list.
        endpoint = resolve_region(GLOBAL_REGION, ctx.partition)
        yield collect_paginated_multi(
            ctx,
            key=_KEY,
            region=GLOBAL_REGION,
            client=ctx.client(self.service, GLOBAL_REGION),
            operation="list_instances",
            result_keys=("Instances",),
            api_calls=self.produces[_KEY],
            transform=lambda data: {**data, "endpoint_region": endpoint},
        )
