"""Compatibility shim for crash privacy gate helpers."""

from drystone.privacy.gate import PrivacyLeakError, privacy_gate

__all__ = ["PrivacyLeakError", "privacy_gate"]
