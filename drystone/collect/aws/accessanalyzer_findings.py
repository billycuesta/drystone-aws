"""Collect regional external-access finding summaries, never resource policies."""

from drystone.audit.accessanalyzer_findings_archive import (
    COLLECTOR,
    FINDINGS,
    LIST_ANALYZERS,
    LIST_FINDINGS,
    project_page,
)
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.collect.aws.network_connections import entry
from drystone.collect.base import Collector

_EXTERNAL_TYPES = frozenset({"ACCOUNT", "ORGANIZATION"})


def _listed(operation, call, **params):
    seen = set()
    while True:
        _, rows, token = project_page(operation, call(**params))
        yield from rows
        if token is None:
            return
        if token in seen:
            raise MalformedNetworkListing
        seen.add(token)
        params["nextToken"] = token


def _findings(ctx, region):
    client = ctx.client("accessanalyzer", region)
    analyzers = list(_listed(LIST_ANALYZERS, lambda **params: client.list_analyzers(**params)))
    rows = []
    for analyzer in analyzers:
        if analyzer["type"] not in _EXTERNAL_TYPES or analyzer["status"] != "ACTIVE":
            continue  # Unused-access and internal-access analyzers are out of scope.
        arn = analyzer["arn"]
        # ListFindingsV2 summaries omit principal, isPublic and action. ListFindings
        # supplies them without a detail or policy read.
        rows.extend(
            {**row, "analyzerArn": arn}
            for row in _listed(
                LIST_FINDINGS,
                lambda **params: client.list_findings(**params),
                analyzerArn=arn,
            )
        )
    return rows  # entry() discards the entire list if any analyzer's page fails.


class AccessAnalyzerFindingsCollector(Collector):
    service = COLLECTOR
    produces = {FINDINGS: (f"access-analyzer:{LIST_ANALYZERS}", f"access-analyzer:{LIST_FINDINGS}")}

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(ctx, region, FINDINGS, self.produces[FINDINGS], _findings, ctx, region)
