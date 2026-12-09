"""Crash classification for expected user-actionable CLI failures."""

from __future__ import annotations

import argparse
from typing import Final

from drystone.ai.config import ConfigError
from drystone.core.errors import UserError

try:  # botocore is a runtime dependency through boto3, but keep import defensive.
    import botocore.exceptions as botocore_exceptions  # type: ignore[import-untyped]

    BotoCoreError = botocore_exceptions.BotoCoreError
    ClientError = botocore_exceptions.ClientError
    _EXPECTED_BOTOCORE_ERRORS = tuple(
        exc_type
        for name in (
            "NoCredentialsError",
            "PartialCredentialsError",
            "ProfileNotFound",
            "NoRegionError",
            "SSOTokenLoadError",
            "TokenRetrievalError",
            "UnauthorizedSSOTokenError",
            "EndpointConnectionError",
            "ConnectTimeoutError",
        )
        if isinstance((exc_type := getattr(botocore_exceptions, name, None)), type)
    )
except Exception:  # pragma: no cover - only for unusual packaging breakage
    BotoCoreError = ClientError = ()
    _EXPECTED_BOTOCORE_ERRORS = ()

EXPECTED_ERROR_TYPES: Final[tuple[type[BaseException], ...]] = (
    argparse.ArgumentError,
    KeyboardInterrupt,
    SystemExit,
    UserError,
    ConfigError,
)
_EXPECTED_CLIENT_CODES: Final[set[str]] = {
    "AccessDenied",
    "AccessDeniedException",
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidClientTokenId",
    "NoCredentialsError",
    "PartialCredentialsError",
    "ProfileNotFound",
    "RequestExpired",
    "RequestLimitExceeded",
    "ThrottlingException",
    "UnauthorizedOperation",
    "UnrecognizedClientException",
}


def is_expected_error(exc: BaseException) -> bool:
    """Return True for user-actionable failures that should not open crash reporting."""

    if isinstance(exc, EXPECTED_ERROR_TYPES):
        return True
    if _EXPECTED_BOTOCORE_ERRORS and isinstance(exc, _EXPECTED_BOTOCORE_ERRORS):
        return True
    if ClientError and isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code", ""))
        return code in _EXPECTED_CLIENT_CODES or "AccessDenied" in code
    return False
