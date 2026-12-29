"""Final privacy gate for text before external use."""

from __future__ import annotations

import re

from drystone.core.runlog import redact_secrets
from drystone.privacy.redact import (
    Redactor,
    contains_ip_literal,
    contains_private_absolute_path,
    hostname_leaks,
)

_ACCOUNT_ID = re.compile(r"(?<![A-Za-z0-9])(?:\d{12}|\d{4}-\d{4}-\d{4})(?![A-Za-z0-9])")
_UUID = re.compile(
    r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"
)
_ARN_WITH_ACCOUNT = re.compile(r"\barn:[^\s:]+:[^\s:]*:[^\s:]*:\d{12}:[^\s]+")
_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")
_AWS_KEY = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")
_ANTHROPIC = re.compile(r"\bsk-ant-[A-Za-z0-9_-]+")


class PrivacyLeakError(RuntimeError):
    """Raised when text still contains data forbidden from external use."""


def privacy_gate(text: str, *, check_absolute_paths: bool = True) -> None:
    """Abort when sensitive patterns remain in outgoing text.

    An absolute path can still leak its prefix even if a component is a placeholder,
    and a masked path does not exempt other paths in the same string.
    ``check_absolute_paths`` is disabled only for AI diagnoses, which are redacted first and
    may legitimately cite harmless system paths such as ``/etc/ssl/certs``.
    """

    redacted = redact_secrets(text)
    account_text = _UUID.sub("<UUID>", text)
    checks = {
        "secret": redacted != text or _AWS_KEY.search(text) or _ANTHROPIC.search(text),
        "account-id": _ACCOUNT_ID.search(account_text),
        "arn-with-account": _ARN_WITH_ACCOUNT.search(text),
        "email": _EMAIL.search(text),
        "ip-address": _IPV4.search(text) or contains_ip_literal(text),
        "hostname": bool(hostname_leaks(text)),
    }
    if check_absolute_paths:
        checks["absolute-path"] = contains_private_absolute_path(text)
    leaked = [name for name, found in checks.items() if found]
    if leaked:
        raise PrivacyLeakError("privacy gate blocked outgoing text: " + ", ".join(leaked))


def mask_model_ips(text: str) -> str:
    """Mask IP literals; typed foreign account names cannot be detected.

    Drystone does not inventory Organizations account names. Names provided by the
    auditor cannot be linked to foreign accounts and are not generically masked.
    """
    import ipaddress

    def ipv4(match: re.Match[str]) -> str:
        try:
            ipaddress.ip_address(match[0])
        except ValueError:
            return match[0]
        return "<ip>"

    text = _IPV4.sub(ipv4, text)
    return re.sub(
        r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:]{1,39}(?![\w:])",
        lambda match: "<ip>" if _is_ipv6(match[0]) else match[0],
        text,
    )


def _is_ipv6(value: str) -> bool:
    import ipaddress

    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address)
    except ValueError:
        return False


def model_gate(text: str) -> None:
    """Check credentials and local paths without treating audit identifiers as leaks."""
    from drystone.ai.safety import credential_gate

    credential_gate(text)
    if contains_private_absolute_path(text):
        raise PrivacyLeakError("model gate blocked outgoing text: absolute-path")


def mask_for_model(text: str, *, typed_credentials: bool = True) -> str:
    """Mask detected secrets and machine paths, then check the resulting text."""
    from drystone.ai.safety import mask_credentials

    masked, credentials = mask_credentials(text)
    if not typed_credentials:
        # Persist a plain marker in the scribe archive and annotations.
        masked = text
        for credential in reversed(credentials):
            start = credential.position
            masked = masked[:start] + "[REDACTED]" + masked[start + credential.length :]
    if contains_private_absolute_path(masked):
        masked = Redactor()._absolute_paths(masked)
    model_gate(masked)
    return masked
