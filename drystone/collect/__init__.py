"""Drystone collector framework: turns live AWS APIs into evidence snapshots."""

from drystone.collect.base import (
    GLOBAL_REGION,
    CollectionContext,
    CollectionProgress,
    Collector,
    CollectorContractError,
    collect_call,
    collect_paginated,
    enforce_contract,
    run_collectors,
)
from drystone.collect.errors import (
    ACCESS_DENIED_CODES,
    SERVICE_DISABLED_CODES,
    classify_error,
    error_code,
    error_message,
)
from drystone.collect.session import (
    GLOBAL_REGION_BY_PARTITION,
    drystone_commit,
    drystone_version,
    make_client,
    resolve_region,
    retry_config,
)

__all__ = [
    "ACCESS_DENIED_CODES",
    "GLOBAL_REGION",
    "GLOBAL_REGION_BY_PARTITION",
    "SERVICE_DISABLED_CODES",
    "CollectionContext",
    "CollectionProgress",
    "Collector",
    "CollectorContractError",
    "classify_error",
    "collect_call",
    "collect_paginated",
    "drystone_commit",
    "drystone_version",
    "enforce_contract",
    "error_code",
    "error_message",
    "make_client",
    "resolve_region",
    "retry_config",
    "run_collectors",
]
