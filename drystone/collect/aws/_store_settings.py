"""Atomic reads and payload-free failure evidence for regional store settings."""

from functools import cache

from drystone.audit.store_settings_archive import (
    LISTS,
    MalformedStoreSettings,
    project_regional_read,
    safe_error_code,
)
from drystone.collect.base import _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus


def regional_client(ctx, service, region):
    """Share one lazy client (and raw recorder hook) across a family's reads."""
    return cache(lambda: ctx.client(service, region))


def listing(operation, pages):
    member, token_key, id_key, _ = LISTS[operation]
    seen, tokens, rows = set(), set(), []
    for page in pages:
        for row in project_regional_read(operation, page)[member]:
            value = row[id_key]
            if value in seen:
                raise MalformedStoreSettings
            seen.add(value)
            rows.append(row)
        if token_key in page:
            token = page[token_key]
            if token in tokens:
                raise MalformedStoreSettings
            tokens.add(token)
    return rows


def collect_entry(ctx, region, key, actions, read, *args):
    try:
        data = read(*args)
    except Exception as exc:  # noqa: BLE001 - discard incomplete reads and their error text
        code = safe_error_code(error_code(exc))
        return _build_entry(
            ctx,
            key=key,
            region=region,
            api_calls=actions,
            data=None,
            status=classify_error(exc),
            code=code,
            message=code,
        )
    return _build_entry(
        ctx, key=key, region=region, api_calls=actions, data=data, status=CollectionStatus.collected
    )
