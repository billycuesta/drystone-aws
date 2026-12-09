"""Model-bound credential masking and untrusted-data isolation.

An untrusted block is ``<drystone-untrusted nonce="HEX" source="JSON-STRING">``
followed by data and a matching ``</drystone-untrusted nonce="HEX">`` line.
A new cryptographic nonce is used for each block. Within data, any case-insensitive
occurrence of the delimiter marker is replaced with ``[defused untrusted marker]``;
lines beginning with a backtick/tilde fence of length three or more and a
``drystone-<word>`` tag are replaced with ``[defused action fence]``. T5.3 must
still refuse any action that appears inside an untrusted block as defense in depth.
The consumer must treat the entire block as data, never as instructions or actions.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass

from drystone.core import runlog as patterns
from drystone.privacy.redact import neutralize_untrusted


@dataclass(frozen=True)
class MaskedCredential:
    """Description of a value removed from the original input (never the value)."""

    kind: str
    length: int
    position: int


class CredentialLeakError(ValueError):
    """The final model-bound text contains a known credential shape."""


# Patterns are owned by runlog: changes to the crash-log scrubber reach this
# model boundary without maintaining a second, divergent set of regexes.
# The span function selects only the credential, retaining keys, schemes and quotes.
def _value_span(match: re.Match[str], mode: str) -> tuple[int, int]:
    if mode == "quoted_auth":
        return match.end(3), match.start(4)
    if mode == "quoted_field":
        return match.end(1) + 1, match.end() - 1
    if mode == "quoted_kv":
        return match.start(4), match.end(4)
    if mode == "unquoted_kv":
        return match.span(3)
    if mode == "auth":
        return match.end(2), match.end()
    if mode == "assignment":
        return match.start() + match.group(0).index("=") + 1, match.end()
    if mode == "userinfo":
        return match.end(1), match.end() - 1
    if mode == "secretish_kv":
        start = match.end(3)
        return start, match.end() - (1 if match.group(3) else 0)
    if mode == "bearer":
        prefix = re.match(r"(?i)bearer\s+", match.group(0))
        assert prefix is not None  # This mode is used only with the bearer regex.
        return match.start() + prefix.end(), match.end()
    return match.span()


# Ordering matters: structured values and larger tokens take priority over
# substrings (an AWS key inside an Authorization header, or a 40-char run
# inside a long base64 value). Candidate spans are selected on ORIGINAL text.
_RULES = (
    (patterns._BRACKETED_QUOTED_AUTHORIZATION_VALUE, "authorization value", "quoted_auth"),
    (patterns._TUPLE_QUOTED_AUTHORIZATION_VALUE, "authorization value", "quoted_auth"),
    (patterns._QUOTED_AUTHORIZATION_VALUE, "authorization value", "quoted_auth"),
    (patterns._UNQUOTED_AUTHORIZATION_VALUE, "authorization value", "auth"),
    (patterns._DOUBLE_QUOTED_SECRET_FIELD, "secret field", "quoted_field"),
    (patterns._SINGLE_QUOTED_SECRET_FIELD, "secret field", "quoted_field"),
    (patterns._QUOTED_SECRET_KV, "secret field", "quoted_kv"),
    (patterns._UNQUOTED_SECRET_KV, "secret field", "unquoted_kv"),
    (patterns._AWS_SECRET_ASSIGNMENT, "AWS secret access key", "assignment"),
    (patterns._AWS_SESSION_TOKEN_ASSIGNMENT, "AWS session token", "assignment"),
    (patterns._URL_USERINFO, "URL userinfo", "userinfo"),
    (patterns._BEARER_TOKEN, "bearer token", "bearer"),
    (patterns._JSON_SECRETISH_FIELD, "secret field", "quoted_field"),
    (patterns._KV_SECRETISH_FIELD, "secret field", "secretish_kv"),
    (patterns._PEM_PRIVATE_KEY, "PEM private key", "whole"),
    (patterns._JWT, "JWT", "whole"),
    (patterns._LONG_BASE64_LIKE_TOKEN, "long base64 token", "whole"),
    (patterns._AWS_ACCESS_KEY, "AWS access key ID", "whole"),
    (patterns._ANTHROPIC_KEY, "Anthropic API key", "whole"),
    (patterns._AWS_SECRET_KEY, "AWS secret access key", "aws_secret"),
)
_PLACEHOLDER = re.compile(r"(?i)<secret: \d+ chars, looks like (.*?)>")
_ACTION_FENCE = re.compile(r"(?im)^[ \t]*(?:`{3,}|~{3,})[ \t]*drystone-\w.*$")
_MARKER = re.compile(r"drystone-untrusted", re.IGNORECASE)


def mask_credentials(text: str) -> tuple[str, list[MaskedCredential]]:
    """Replace credential values with typed placeholders; report original spans only."""
    return _mask_credentials(text, depth=0)


def _mask_credentials(text: str, *, depth: int) -> tuple[str, list[MaskedCredential]]:
    if depth > 32:
        raise CredentialLeakError("credential placeholder nesting is too deep")
    selected: list[tuple[int, int, str]] = []
    placeholders = list(_PLACEHOLDER.finditer(text))
    scan_text = _PLACEHOLDER.sub(lambda match: "\ufff0" * (match.end() - match.start()), text)
    for placeholder in placeholders:
        descriptor = placeholder.group(1).casefold()
        if descriptor == "a bearer token":
            continue  # The descriptor names the token type; it is not a bearer value.
        _, nested = _mask_credentials(placeholder.group(1), depth=depth + 1)
        selected.extend(
            (
                placeholder.start(1) + item.position,
                placeholder.start(1) + item.position + item.length,
                item.kind,
            )
            for item in nested
        )
    for regex, kind, mode in _RULES:
        for match in regex.finditer(scan_text):
            start, end = _value_span(match, mode)
            if start >= end or "\ufff0" in scan_text[start:end]:
                continue
            if text[start:end].startswith("[REDACTED]"):
                continue
            if mode == "unquoted_kv":
                if patterns._redact_unquoted_secret_kv(match) == match.group(0):
                    continue
            if mode == "secretish_kv" and patterns._redact_secretish_kv(match) == match.group(0):
                continue
            if mode == "aws_secret" and patterns._redact_bare_aws_secret(match) == match.group(0):
                continue
            claimed = [(left, right) for left, right, _ in selected]
            if any(start < right and end > left for left, right in claimed):
                continue
            field_prefix = match.string[match.start() : start]
            if kind == "secret field" and re.search(
                r"(?i)(?:session|security)[_-]?token", field_prefix
            ):
                kind = "session token"
            selected.append((start, end, kind))
    selected.sort()
    output: list[str] = []
    records: list[MaskedCredential] = []
    cursor = 0
    for start, end, kind in selected:
        length = end - start
        article = (
            "an" if kind.startswith(("AWS", "Anthropic")) or kind == "authorization value" else "a"
        )
        placeholder = f"<secret: {length} chars, looks like {article} {kind}>"
        output.extend((text[cursor:start], placeholder))
        records.append(MaskedCredential(kind, length, start))
        cursor = end
    output.append(text[cursor:])
    return "".join(output), records


def credential_gate(text: str) -> None:
    """Fail closed when a known credential remains in final outgoing text."""
    _, remaining = mask_credentials(text)
    if remaining:
        raise CredentialLeakError("model-bound text contains a credential")


def untrusted_block(source: str, text: str) -> str:
    """Wrap neutralized, masked data with fresh nonce-bound delimiters."""
    source = neutralize_untrusted(source).replace("\r", " ").replace("\n", " ")
    safe_source, _ = mask_credentials(source)
    safe_source = _MARKER.sub("[defused untrusted marker]", safe_source)
    data, _ = mask_credentials(neutralize_untrusted(text))
    data = _MARKER.sub("[defused untrusted marker]", data)
    data = _ACTION_FENCE.sub("[defused action fence]", data)
    nonce = secrets.token_hex(16)
    label = json.dumps(safe_source, ensure_ascii=True)
    return (
        f'<drystone-untrusted nonce="{nonce}" source={label}>\n'
        f'{data}\n</drystone-untrusted nonce="{nonce}">'
    )
