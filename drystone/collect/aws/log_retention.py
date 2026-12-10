"""Read retention settings, not events, for the account's CloudWatch log groups."""

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.log_retention_archive import (
    ACTION,
    COLLECTOR,
    LOG_GROUPS,
    MalformedLogGroupPage,
    project_log_groups,
)
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus


class LogRetentionCollector(Collector):
    service = COLLECTOR
    scope = "regional"
    produces = {LOG_GROUPS: (ACTION,)}

    def collect(self, ctx):
        for region in ctx.regions:
            try:
                rows = self._rows(ctx.client("logs", region))
            except Exception as exc:  # noqa: BLE001 - discard incomplete reads and opaque error text
                code = (
                    "MalformedLogGroupPage"
                    if isinstance(exc, MalformedLogGroupPage)
                    else aws_error_code(error_code(exc))
                )
                yield _build_entry(
                    ctx,
                    key=LOG_GROUPS,
                    region=region,
                    status=classify_error(exc),
                    data=None,
                    api_calls=(ACTION,),
                    code=code,
                    message=code,
                )
            else:
                yield _build_entry(
                    ctx,
                    key=LOG_GROUPS,
                    region=region,
                    status=CollectionStatus.collected,
                    data=rows,
                    api_calls=(ACTION,),
                )

    @staticmethod
    def _rows(client):
        indexed, cursors = {}, set()
        for page in client.get_paginator("describe_log_groups").paginate():
            rows, token = project_log_groups(page)
            if token is not None:
                if token in cursors:
                    raise MalformedLogGroupPage
                cursors.add(token)
            for row in rows:
                name = row["LogGroupName"]
                if name in indexed:
                    raise MalformedLogGroupPage
                indexed[name] = row
        return [indexed[name] for name in sorted(indexed)]
