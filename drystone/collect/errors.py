"""Mapping of AWS API errors to ``CollectionStatus`` values.

Errors are never swallowed into empty data: the collector records the
classified status plus the original error code and message.
"""

from collections.abc import Iterable

from botocore.exceptions import ClientError

from drystone.core.evidence import CollectionStatus

# ClientError codes meaning the caller lacks permissions.
ACCESS_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "AuthorizationError",
    }
)

# ClientError codes meaning the service is not enabled/subscribed in the account.
# Collectors may extend this set per call via ``classify_error(..., service_disabled=...)``.
SERVICE_DISABLED_CODES = frozenset({"OptInRequired", "SubscriptionRequiredException"})


def error_code(exc: BaseException) -> str:
    """Best available machine-readable error code for ``exc``."""
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def error_message(exc: BaseException) -> str:
    """Human-readable error message, falling back to the exception type."""
    return str(exc) or type(exc).__name__


def classify_error(exc: BaseException, *, service_disabled: Iterable[str] = ()) -> CollectionStatus:
    """Classify an API exception into a non-collected ``CollectionStatus``.

    - Known access-denied codes -> ``access_denied``.
    - Known service-disabled codes (plus per-collector extras) -> ``service_disabled``.
    - Anything else, including throttling after retries and connection errors, -> ``error``.
    """
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ACCESS_DENIED_CODES:
            return CollectionStatus.access_denied
        if code in SERVICE_DISABLED_CODES or code in set(service_disabled):
            return CollectionStatus.service_disabled
    return CollectionStatus.error
