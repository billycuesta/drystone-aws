"""Parse and normalize AWS IAM policy documents without AWS dependencies."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote


class PolicyError(ValueError):
    """Raised when a policy document is malformed or has invalid field types."""


_LIST_FIELDS = (
    "Action",
    "NotAction",
    "Resource",
    "NotResource",
)


def _as_string_list(value: Any, field: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return list(value)
    raise PolicyError(f"{field} must be a string or a list/tuple of strings")


def _normalize_principal(value: Any, field: str) -> dict[str, list[str]]:
    if isinstance(value, str):
        return {"AWS": [value]}
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return {"AWS": list(value)}
    if not isinstance(value, Mapping):
        raise PolicyError(f"{field} must be a string or an object")
    normalized: dict[str, list[str]] = {}
    for kind, principals in value.items():
        if not isinstance(kind, str):
            raise PolicyError(f"{field} principal types must be strings")
        normalized[kind] = _as_string_list(principals, f"{field}.{kind}")
    return normalized


def parse_policy(document: dict[str, Any] | str) -> dict[str, Any]:
    """Return a normalized policy from a dict, JSON, or URL-encoded GAAD JSON.

    Action-like scalar/list fields are normalized to lists. A single statement
    is normalized to a list. Trust-policy Resource is optional; the evaluator
    treats a missing Resource as unknown rather than granting access.
    """
    if isinstance(document, str):
        text = document.strip()
        if not text:
            raise PolicyError("policy document is empty")
        candidates = [text]
        decoded = unquote(text)
        if decoded != text:
            candidates.append(decoded)
        errors: list[str] = []
        for candidate in candidates:
            try:
                document = json.loads(candidate)
                break
            except json.JSONDecodeError as exc:
                errors.append(str(exc))
        else:
            raise PolicyError(f"invalid policy JSON: {errors[-1]}")

    if not isinstance(document, Mapping):
        raise PolicyError("policy document must be a JSON object")

    raw_statements = document.get("Statement")
    if isinstance(raw_statements, Mapping):
        raw_statements = [raw_statements]
    if isinstance(raw_statements, tuple):
        raw_statements = list(raw_statements)
    if not isinstance(raw_statements, list) or not raw_statements:
        raise PolicyError("Statement must be a non-empty object or list")

    statements: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_statements):
        prefix = f"Statement[{index}]"
        if not isinstance(raw, Mapping):
            raise PolicyError(f"{prefix} must be an object")
        statement = dict(raw)
        effect = statement.get("Effect")
        if effect not in ("Allow", "Deny"):
            raise PolicyError(f"{prefix}.Effect must be Allow or Deny")
        if ("Action" in statement) == ("NotAction" in statement):
            raise PolicyError(f"{prefix} must contain exactly one of Action or NotAction")
        if "Resource" in statement and "NotResource" in statement:
            raise PolicyError(f"{prefix} cannot contain both Resource and NotResource")
        for field in _LIST_FIELDS:
            if field in statement:
                statement[field] = _as_string_list(statement[field], f"{prefix}.{field}")
        for field in ("Principal", "NotPrincipal"):
            if field in statement:
                statement[field] = _normalize_principal(statement[field], f"{prefix}.{field}")
        if "Condition" in statement and not isinstance(statement["Condition"], Mapping):
            raise PolicyError(f"{prefix}.Condition must be an object")
        statements.append(statement)

    normalized = dict(document)
    normalized["Statement"] = statements
    return normalized


class PolicyDocument(dict[str, Any]):
    """Typed-by-convention alias retained for callers that prefer a named type."""


def normalize_policy(document: dict[str, Any] | str) -> PolicyDocument:
    """Parse a policy and wrap the normalized result in ``PolicyDocument``."""
    return PolicyDocument(parse_policy(document))


def _pattern_list(statement: Mapping[str, Any], field: str) -> list[str]:
    value = statement.get(field, [])
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return []


def exclusion_deny_note(statement: Mapping[str, Any]) -> str | None:
    """Annotation for a Deny written as an exclusion list, or None if it is not one.

    ``NotAction`` and ``NotResource`` deny everything except the named slice. Under
    the conservative rule (REV-IAM-6) such a Deny never removes a finding: it can
    leave the very permissions needed to delete the Deny - ``NotAction iam:*`` keeps
    all of IAM - and deciding what it spares is inference, not evidence. Reporting
    it keeps the finding visible instead of trading it for a false PASS.
    """
    if statement.get("Effect") != "Deny":
        return None
    parts = []
    if "NotAction" in statement:
        kept = ", ".join(_pattern_list(statement, "NotAction")) or "nothing"
        parts.append(f"every action except {kept}")
    if "NotResource" in statement:
        kept = ", ".join(_pattern_list(statement, "NotResource")) or "nothing"
        parts.append(f"every resource except {kept}")
    return "a Deny excludes " + "; ".join(parts) if parts else None
