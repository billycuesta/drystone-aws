"""Read Macie job metadata and aggregate finding counts, never finding bodies."""

from botocore.exceptions import ClientError

from drystone.audit.data_access_archive import aws_error_code
from drystone.audit.macie_archive import (
    COLLECTOR,
    GROUPS,
    JOBS,
    JOBS_ACTION,
    STATS,
    STATS_ACTION,
    MalformedMacieResponse,
    project_counts,
    project_jobs,
)
from drystone.collect.aws.security_services import macie_not_enabled
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus

NOT_ENABLED = "MacieNotEnabled"
_CRITERIA = {"criterion": {"archived": {"eq": ["false"]}}}
_SORT = {"attributeName": "count", "orderBy": "DESC"}


class _NotEnabled(Exception):
    """Macie answered that it is not enabled in the region."""


def _is_not_enabled(exc):
    if not isinstance(exc, ClientError) or error_code(exc) != "AccessDeniedException":
        return False
    message = str(exc.response.get("Error", {}).get("Message", ""))
    return macie_not_enabled(message)


class MacieDiscoveryCollector(Collector):
    service = COLLECTOR
    scope = "regional"
    produces = {JOBS: (JOBS_ACTION,), STATS: (STATS_ACTION,)}

    def collect(self, ctx):
        for region in ctx.regions:
            disabled, client = False, None
            for key, action, read in (
                (JOBS, JOBS_ACTION, self._jobs),
                (STATS, STATS_ACTION, self._statistics),
            ):
                try:
                    if disabled:
                        raise _NotEnabled
                    client = client or ctx.client("macie2", region)
                    data = read(client)
                except Exception as exc:  # noqa: BLE001 - discard incomplete reads and opaque text
                    if isinstance(exc, _NotEnabled) or _is_not_enabled(exc):
                        disabled = True
                        status, code = CollectionStatus.service_disabled, NOT_ENABLED
                    else:
                        status = classify_error(exc)
                        code = (
                            "MalformedMacieResponse"
                            if isinstance(exc, MalformedMacieResponse)
                            else aws_error_code(error_code(exc))
                        )
                    yield _build_entry(
                        ctx,
                        key=key,
                        region=region,
                        status=status,
                        data=None,
                        api_calls=(action,),
                        code=code,
                        message=code,
                    )
                else:
                    yield _build_entry(
                        ctx,
                        key=key,
                        region=region,
                        status=CollectionStatus.collected,
                        data=data,
                        api_calls=(action,),
                    )

    @staticmethod
    def _jobs(client):
        indexed, cursors = {}, set()
        for page in client.get_paginator("list_classification_jobs").paginate():
            rows, token = project_jobs(page)
            if token is not None:
                if token in cursors:
                    raise MalformedMacieResponse
                cursors.add(token)
            for row in rows:
                if row["JobId"] in indexed:
                    raise MalformedMacieResponse
                indexed[row["JobId"]] = row
        return [indexed[job_id] for job_id in sorted(indexed)]

    @staticmethod
    def _statistics(client):
        # The API has no continuation token; each group is one aggregate answer.
        return {
            field: project_counts(
                group,
                client.get_finding_statistics(
                    findingCriteria=_CRITERIA, groupBy=group, sortCriteria=_SORT
                ),
            )
            for group, field in GROUPS.items()
        }
