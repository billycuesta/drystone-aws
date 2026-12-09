"""Privacy redaction and gating helpers for Drystone."""

from drystone.privacy.gate import PrivacyLeakError, mask_for_model, model_gate, privacy_gate
from drystone.privacy.redact import (
    Redactor,
    contains_ip_literal,
    contains_private_absolute_path,
    fenced_block,
    neutralize_untrusted,
    redact_for_sharing,
)

__all__ = [
    "PrivacyLeakError",
    "Redactor",
    "contains_ip_literal",
    "contains_private_absolute_path",
    "fenced_block",
    "mask_for_model",
    "model_gate",
    "neutralize_untrusted",
    "privacy_gate",
    "redact_for_sharing",
]
