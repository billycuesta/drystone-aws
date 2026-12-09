"""Crash reporting package."""

from drystone.crash.bundle import write_crash_bundle
from drystone.crash.classify import EXPECTED_ERROR_TYPES, is_expected_error
from drystone.crash.flow import build_ai_prompt, handle_crash
from drystone.crash.gate import PrivacyLeakError, privacy_gate
from drystone.crash.redact import redact_for_sharing
from drystone.crash.types import CrashContext, CrashFlowResult

__all__ = [
    "EXPECTED_ERROR_TYPES",
    "CrashContext",
    "CrashFlowResult",
    "PrivacyLeakError",
    "build_ai_prompt",
    "handle_crash",
    "is_expected_error",
    "privacy_gate",
    "redact_for_sharing",
    "write_crash_bundle",
]
