"""Inspector coverage projected to counts; no per-resource data reaches disk."""

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import replace

from drystone.collect.base import CollectionContext, _build_entry
from drystone.core.evidence import CollectionStatus, EvidenceEntry

COVERAGE_KEY = "inspector2/coverage"
STATUS_KEY = "inspector2/account_status"
STATUS_ACTION = "inspector2:BatchGetAccountStatus"
LIST_ACTION = "inspector2:ListCoverage"
ACCOUNT_STATES = frozenset(
    {"ENABLED", "DISABLED", "ENABLING", "DISABLING", "SUSPENDING", "SUSPENDED"}
)
SCAN_STATES = frozenset({"ACTIVE", "INACTIVE"})
SCAN_TYPES = frozenset({"NETWORK", "PACKAGE", "CODE"})
GROUP_FIELDS = ("resource_type", "scan_type", "scan_status_code", "scan_status_reason")
_RESOURCE_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9_./]{0,99}")
_REASON = re.compile(r"[A-Z][A-Z_0-9]{0,99}")


def account_settings(data, account_id):
    """Use only the requested account's saved Inspector account status."""
    accounts = data.get("accounts") if isinstance(data, Mapping) else None
    if not isinstance(accounts, (tuple, list)):
        return None, {}
    matches = [
        row for row in accounts if isinstance(row, Mapping) and row.get("accountId") == account_id
    ]
    if len(matches) != 1:
        return None, {}
    account = matches[0]

    def status(value):
        if isinstance(value, Mapping) and isinstance(state := value.get("status"), str):
            return state if state in ACCOUNT_STATES else None
        return None

    settings = account.get("resourceState")
    return status(account.get("state")), {
        key: state
        for key in ("ec2", "ecr", "lambda", "lambdaCode", "codeRepository")
        if isinstance(settings, Mapping) and (state := status(settings.get(key)))
    }


def valid_group(fields):
    resource_type, scan_type, code, reason = fields
    return (
        isinstance(resource_type, str)
        and _RESOURCE_TYPE.fullmatch(resource_type) is not None
        and (scan_type is None or isinstance(scan_type, str) and scan_type in SCAN_TYPES)
        and (code is None or isinstance(code, str) and code in SCAN_STATES)
        and (reason is None or isinstance(reason, str) and _REASON.fullmatch(reason) is not None)
        and ((code is None) == (reason is None))
    )


def _page_counts(page):
    if not isinstance(page, Mapping) or "Error" in page:
        raise ValueError("Invalid Inspector coverage response")
    resources = page.get("coveredResources")
    if not isinstance(resources, list) or (
        "nextToken" in page and not isinstance(page["nextToken"], str)
    ):
        raise ValueError("Invalid Inspector coverage page")
    counts = Counter()
    for resource in resources:
        if not isinstance(resource, Mapping):
            raise ValueError("Invalid Inspector coverage resource")
        status = resource.get("scanStatus", {})
        if "scanStatus" in resource and (
            not isinstance(status, Mapping)
            or not isinstance(status.get("statusCode"), str)
            or not isinstance(status.get("reason"), str)
        ):
            raise ValueError("Invalid Inspector scan status")
        if "scanType" in resource and not isinstance(resource["scanType"], str):
            raise ValueError("Invalid Inspector scan type")
        group = (
            resource.get("resourceType"),
            resource.get("scanType"),
            status.get("statusCode"),
            status.get("reason"),
        )
        if not valid_group(group):
            raise ValueError("Invalid Inspector scan group")
        counts[group] += 1
    return counts


def _rows(counts):
    return [
        {key: value for key, value in zip(GROUP_FIELDS, group, strict=True) if value is not None}
        | {"count": count}
        for group, count in sorted(counts.items(), key=lambda item: tuple(v or "" for v in item[0]))
    ]


class _CoverageArchive:
    """Project Inspector pagination responses before the normal raw recorder sees them."""

    def __init__(self, recorder):
        self.recorder = recorder

    def capture(self, **record):
        if record["operation"] != "ListCoverage":
            self.recorder.capture(**record)
            return
        record.update(params={}, response_metadata={})
        try:
            if record.get("error"):
                raise ValueError("Inspector coverage request failed")
            record["response"] = {"rows": _rows(_page_counts(record["response"]))}
        except ValueError:
            record.update(response=None, error={"code": "InspectorCoverageUnavailable"})
        self.recorder.capture(**record)


def recording_context(ctx: CollectionContext) -> CollectionContext:
    if ctx.raw_recorder is None:
        return ctx
    return replace(ctx, raw_recorder=_CoverageArchive(ctx.raw_recorder))


def collect_coverage(ctx: CollectionContext, account: EvidenceEntry, client) -> EvidenceEntry:
    region = account.region
    state, settings = account_settings(account.data, ctx.account_id)
    actions = (STATUS_ACTION,)
    if state is not None:
        counts = Counter()
        try:
            if state != "DISABLED":
                actions += (LIST_ACTION,)
                # Statistics only groups on one dimension and cannot group by scan type.
                # Scope the one paginated read to this account (also for delegated admins).
                for page in client.get_paginator("list_coverage").paginate(
                    filterCriteria={
                        "accountId": [{"comparison": "EQUALS", "value": ctx.account_id}]
                    }
                ):
                    counts.update(_page_counts(page))
        except Exception:  # noqa: BLE001 - any failed or invalid page invalidates the region
            pass
        else:
            data = {"rows": _rows(counts)}
            if code_state := settings.get("lambdaCode"):
                data["code_scanning_status"] = code_state
            return _build_entry(
                ctx,
                key=COVERAGE_KEY,
                region=region,
                status=CollectionStatus.collected,
                data=data,
                api_calls=actions,
            )
    return _build_entry(
        ctx,
        key=COVERAGE_KEY,
        region=region,
        status=CollectionStatus.error,
        data=None,
        api_calls=actions,
        code="InspectorCoverageUnavailable",
        message="Inspector coverage could not be established for this region.",
    )
