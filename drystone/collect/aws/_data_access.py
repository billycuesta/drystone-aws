"""Project paginated data access metadata before building evidence entries."""

from drystone.audit.data_access_archive import LIST_FIELDS, aws_error_code, project_read
from drystone.collect.base import _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus


class MalformedListing(ValueError):
    """The listing response does not establish a usable inventory."""


def projected_listing(ctx, *, key, region, service, operation, pages):
    api_calls = (f"{service}:{operation}",)
    rows = []
    try:
        for page in pages:
            status, data = project_read(operation, page)
            if status == "malformed":
                raise MalformedListing
            rows.extend(data[LIST_FIELDS[operation]])
    except Exception as exc:  # noqa: BLE001 - any failed page invalidates the listing
        code = (
            "MalformedListing"
            if isinstance(exc, MalformedListing)
            else aws_error_code(error_code(exc))
        )
        return _build_entry(
            ctx,
            key=key,
            region=region,
            api_calls=api_calls,
            status=classify_error(exc),
            data=None,
            code=code,
            message=code,
        )
    return _build_entry(
        ctx,
        key=key,
        region=region,
        api_calls=api_calls,
        status=CollectionStatus.collected,
        data=rows,
    )
