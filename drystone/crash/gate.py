"""Crash privacy checks augment the shared privacy gate with bundle-scoped literals."""

from drystone.crash.known_values import KnownValues
from drystone.privacy.gate import PrivacyLeakError, privacy_gate

__all__ = ["PrivacyLeakError", "known_value_gate", "privacy_gate"]


def known_value_gate(text: str, known_values: KnownValues) -> None:
    if known_values.contains(text):
        raise PrivacyLeakError("privacy gate blocked outgoing text: known private value")
