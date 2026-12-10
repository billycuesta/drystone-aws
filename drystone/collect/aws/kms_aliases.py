"""Read KMS aliases independently of the older per-key inventory reads."""

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.kms_aliases_archive import (
    ACTION,
    ALIASES,
    COLLECTOR,
    MalformedAliasPage,
    project_aliases,
)
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus


class KmsAliasesCollector(Collector):
    service = COLLECTOR
    scope = "regional"
    produces = {ALIASES: (ACTION,)}

    def collect(self, ctx):
        for region in ctx.regions:
            yield self._region(ctx, region)

    def _region(self, ctx, region):
        rows, markers = {}, set()
        marker = None
        try:
            client = ctx.client("kms", region)
            while True:
                page, marker = project_aliases(
                    client.list_aliases(**({"Marker": marker} if marker else {}))
                )
                for row in page:
                    name = row["AliasName"]
                    if name in rows:
                        raise MalformedAliasPage
                    rows[name] = row
                if marker is None:
                    break
                if marker in markers:
                    raise MalformedAliasPage
                markers.add(marker)
        except Exception as exc:  # noqa: BLE001 - discard every page on failure
            code = (
                error_code(exc) if not isinstance(exc, MalformedAliasPage) else "MalformedAliasPage"
            )
            code = aws_error_code(code)
            return _build_entry(
                ctx,
                key=ALIASES,
                region=region,
                status=classify_error(exc),
                data=None,
                api_calls=(ACTION,),
                code=code,
                message=code,
            )
        return _build_entry(
            ctx,
            key=ALIASES,
            region=region,
            status=CollectionStatus.collected,
            data=list(rows.values()),
            api_calls=(ACTION,),
        )
