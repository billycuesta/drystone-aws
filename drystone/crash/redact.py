"""Compatibility shim for crash redaction helpers."""

from drystone.privacy.redact import (
    Redactor,
    contains_ip_literal,
    contains_private_absolute_path,
    fenced_block,
    neutralize_untrusted,
    redact_for_sharing,
)

__all__ = [
    "Redactor",
    "contains_ip_literal",
    "contains_private_absolute_path",
    "fenced_block",
    "neutralize_untrusted",
    "redact_for_sharing",
]
