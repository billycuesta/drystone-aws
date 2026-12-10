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

from drystone.ai._configuration_references import (
    BOUNDED_SECRETISH_NAME,
    ConfigurationReferences,
    high_entropy,
)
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


# A narrow service token must not steal the prefix of a longer credential run.
_TOKEN_END = r"(?![A-Za-z0-9_+/=.-])"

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
    (
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})" + _TOKEN_END
        ),
        "GitHub token",
        "whole",
    ),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,255}" + _TOKEN_END), "GitLab token", "whole"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,255}" + _TOKEN_END), "Slack token", "whole"),
    (
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}" + _TOKEN_END),
        "Stripe key",
        "whole",
    ),
    (re.compile(r"\bAIza[A-Za-z0-9_-]{35}" + _TOKEN_END), "Google API key", "whole"),
    (patterns._LONG_BASE64_LIKE_TOKEN, "long base64 token", "whole"),
    (patterns._AWS_ACCESS_KEY, "AWS access key ID", "whole"),
    (patterns._ANTHROPIC_KEY, "Anthropic API key", "whole"),
    (patterns._AWS_SECRET_KEY, "AWS secret access key", "aws_secret"),
)
_MASK_KINDS = {kind for _, kind, _ in _RULES} | {"session token"}
_PLACEHOLDER = re.compile(
    r"<secret: [0-9]+ chars, looks like (?:a|an) (?:"
    + "|".join(re.escape(kind) for kind in sorted(_MASK_KINDS))
    + r")>"
)
_AUTH_LIST_ITEM = re.compile(r"""\s*,\s*b?(["'])(?:\\.|(?!\1).)*\1""")
_BEARER_SCHEME = re.compile(r"(?i)bearer[ \t]+")
_ACTION_FENCE = re.compile(r"(?im)^[ \t]*(?:`{3,}|~{3,})[ \t]*drystone-\w.*$")
_MARKER = re.compile(r"drystone-untrusted", re.IGNORECASE)


def mask_credentials(text: str) -> tuple[str, list[MaskedCredential]]:
    """Replace credential values with typed placeholders; report original spans only."""
    return _mask_credentials(text)


_CONFIGURATION_RULES = (
    (
        re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_+/-]{24,}={0,2}(?![A-Za-z0-9_-])"),
        "high-randomness string",
        "entropy",
    ),
)
_FIELD_HINT = re.compile(patterns._SECRETISH_NAME, re.IGNORECASE)
# Same rule as the masker's, with a bounded name prefix so review scans stay linear.
_BOUNDED_SECRETISH_KV = re.compile(
    rf"(?i)(?<![A-Za-z0-9])({BOUNDED_SECRETISH_NAME})([ \t]*[=:][ \t]*)([\"']?)"
    rf"(?!\[REDACTED\])[^\s,;}}\"']+\3"
)
_REVIEW_RULES = tuple(
    (_BOUNDED_SECRETISH_KV if regex is patterns._KV_SECRETISH_FIELD else regex, kind, mode)
    for regex, kind, mode in _RULES
)
_PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


def configuration_credentials(
    text: str, field: str = "", *, location: bool = False, script: bool = False
) -> list[MaskedCredential]:
    """Review a configuration value; keep the stricter checks for names we might save or show."""
    field = field.rsplit("/", 1)[-1]
    references = None if location else ConfigurationReferences(text, field, script=script)
    records = _credential_spans(text, configuration=True, references=references)
    hinted = (
        references.hinted and not references.scalar if references else _FIELD_HINT.fullmatch(field)
    )
    if not records and text.strip() and hinted:
        return [MaskedCredential("credential-like field", len(text), 0)]
    return [MaskedCredential(kind, end - start, start) for start, end, kind in records]


def _candidates(regex, mode, scan_text, authorization_lists):
    for match in regex.finditer(scan_text):
        start, end = _value_span(match, mode)
        if regex is not patterns._BRACKETED_QUOTED_AUTHORIZATION_VALUE:
            yield match, start, end
            continue
        authorization_lists.add(match.start())
        yield match, start, end
        cursor = match.end()
        while item := _AUTH_LIST_ITEM.match(scan_text, cursor):
            yield match, item.end(1), item.end() - 1
            cursor = item.end()


def _unmasked_parts(text, start, end, mode):
    placeholders = list(_PLACEHOLDER.finditer(text, start, end))
    if not placeholders:
        yield start, end
        return
    cursor = start
    if mode == "auth" and (scheme := _BEARER_SCHEME.match(text, start, end)):
        # The scheme is public; preserve it on partially masked Bearer headers.
        cursor = scheme.end()
    for placeholder in placeholders:
        if text[cursor : placeholder.start()].strip():
            yield cursor, placeholder.start()
        cursor = placeholder.end()
    if text[cursor:end].strip():
        yield cursor, end


def _credential_spans(
    text: str, *, configuration: bool = False, references: ConfigurationReferences | None = None
) -> list[tuple[int, int, str]]:
    selected: list[tuple[int, int, str]] = []
    claimed: list[tuple[int, int]] = []
    authorization_lists: set[int] = set()
    # Keep offsets and scan through typed placeholders in structured values, including
    # Bearer tokens. Only exact placeholders in the original text are exempt from masking.
    scan_text = _PLACEHOLDER.sub(lambda match: "~" * len(match.group()), text)
    # The model's existing gate is intentionally stricter about false positives.
    # Entropy and field-name hints are review signals, not prompt-blocking rules.
    rules = (*_REVIEW_RULES, *_CONFIGURATION_RULES) if configuration else _RULES
    if references is not None:
        rules = (*rules, (_PRIVATE_KEY_HEADER, "PEM private key", "whole"))
    for regex, kind, mode in rules:
        for match, start, end in _candidates(regex, mode, scan_text, authorization_lists):
            if start >= end or text.startswith("[REDACTED]", start, end):
                continue
            if mode in {"auth", "unquoted_kv"} and match.start() in authorization_lists:
                # Do not let the scalar fallbacks consume the list syntax.
                continue
            if mode == "unquoted_kv":
                if patterns._redact_unquoted_secret_kv(match) == match.group(0):
                    continue
            if mode == "secretish_kv" and patterns._redact_secretish_kv(match) == match.group(0):
                continue
            if mode == "aws_secret" and patterns._redact_bare_aws_secret(match) == match.group(0):
                continue
            if references is not None:
                if references.ignores(start, end, kind, mode):
                    continue
                if kind == "secret field" or mode == "assignment":
                    end = references.extend(start, end)
            if mode == "entropy" and not high_entropy(text[start:end]):
                continue
            if any(start < right and end > left for left, right in claimed):
                continue
            # Claim a quoted value's delimiters too, even if the value is already
            # masked. A scalar fallback may see the opening quote as a token.
            quoted = mode in {"quoted_auth", "quoted_field", "quoted_kv"}
            claimed.append((start - 1, end + 1) if quoted else (start, end))
            field_prefix = match.string[match.start() : start]
            if kind == "secret field" and re.search(
                r"(?i)(?:session|security)[_-]?token", field_prefix
            ):
                kind = "session token"
            selected.extend(
                (left, right, kind) for left, right in _unmasked_parts(text, start, end, mode)
            )
    if references is not None:
        for start, end, kind in references.extra:
            if not any(start < right and end > left for left, right in claimed):
                selected.extend(
                    (left, right, kind)
                    for left, right in _unmasked_parts(text, start, end, "whole")
                )
                claimed.append((start, end))
    return sorted(selected)


def _mask_credentials(text: str) -> tuple[str, list[MaskedCredential]]:
    selected = _credential_spans(text)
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
