"""Access Analyzer collector (regional, one entry per region).

``accessanalyzer/analyzers``: an empty collected list is a REAL state ("the
region has no analyzer"), never an error (audit/iam-catalog.md).
"""

from collections.abc import Iterable

from drystone.collect.base import CollectionContext, Collector, collect_paginated
from drystone.core.evidence import EvidenceEntry

_KEY_ANALYZERS = "accessanalyzer/analyzers"


class AccessAnalyzerCollector(Collector):
    service = "access-analyzer"
    scope = "regional"
    produces = {_KEY_ANALYZERS: ("access-analyzer:ListAnalyzers",)}

    def collect(self, ctx: CollectionContext) -> Iterable[EvidenceEntry]:
        return [
            collect_paginated(
                ctx,
                key=_KEY_ANALYZERS,
                region=region,
                client=ctx.client("accessanalyzer", region),
                operation="list_analyzers",
                result_key="analyzers",
                api_calls=self.produces[_KEY_ANALYZERS],
            )
            for region in ctx.regions
        ]
