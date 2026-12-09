"""Detect unconditional wildcard grants in resource policies.

This is a statement-level signal, not an effective permissions evaluator:
resource scope and the effect of other statements or policies are not assessed.
"""

import json
from collections.abc import Mapping
from typing import Literal

Access = Literal["yes", "no", "unknown"]
_PRINCIPAL_TYPES = ("AWS", "CanonicalUser", "Federated", "Service")
_WILDCARD_ACTIONS = ("*", "*:*")


def _strings(value: object) -> tuple[str, ...] | None:
    if isinstance(value, str):
        return (value,) if value else None
    if isinstance(value, (list, tuple)) and value:
        if all(isinstance(item, str) and item for item in value):
            return tuple(value)
    return None


def _wildcard_principal(value: object) -> bool | None:
    if not isinstance(value, Mapping):
        principals = _strings(value)
        return None if principals is None else "*" in principals
    if not value:
        return None
    wildcard = False
    for kind, members in value.items():
        principals = _strings(members)
        if kind not in _PRINCIPAL_TYPES or principals is None:
            return None
        if kind == "AWS" and "*" in principals:
            wildcard = True
    return wildcard


def statement_access(statement: object) -> Access:
    """Classify one parsed statement. Deny statements do not grant access."""
    try:
        if not isinstance(statement, Mapping):
            return "unknown"
        effect = statement.get("Effect")
        if effect == "Deny":
            return "no"
        if effect != "Allow" or "NotAction" in statement or "NotPrincipal" in statement:
            return "unknown"
        actions = _strings(statement.get("Action"))
        wildcard_principal = _wildcard_principal(statement.get("Principal"))
        condition = statement.get("Condition", {})
        if actions is None or wildcard_principal is None or not isinstance(condition, Mapping):
            return "unknown"
        # An empty condition block imposes no restriction.
        if not condition and wildcard_principal and any(a in _WILDCARD_ACTIONS for a in actions):
            return "yes"
        return "no"
    except Exception:
        # A caller-supplied Mapping can fail even on read; keep this statement unknown.
        return "unknown"


def _statement_public_evidence(statement: object) -> tuple[Access, bool]:
    try:
        if (
            not isinstance(statement, Mapping)
            or "NotAction" in statement
            or "NotPrincipal" in statement
        ):
            return "unknown", False
        effect = statement.get("Effect")
        wildcard = _wildcard_principal(statement.get("Principal"))
        if (
            effect not in ("Allow", "Deny")
            or wildcard is None
            or _strings(statement.get("Action")) is None
        ):
            return "unknown", False
        if effect == "Deny":
            if not isinstance(statement.get("Condition", {}), Mapping):
                return "unknown", False
            return "no", False
        if not wildcard:
            return "no", True
        if "Condition" in statement:
            return "unknown", False
        return "yes", False
    except Exception:
        return "unknown", False


def statement_public(statement: object) -> Access:
    """Detect an unconditional public grant, independently of its action scope."""
    return _statement_public_evidence(statement)[0]


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate policy JSON key")
    return result


def _invalid_constant(value: str) -> None:
    raise ValueError(f"invalid policy JSON constant: {value}")


def _statements(document: object) -> list | tuple:
    if isinstance(document, str):
        document = json.loads(
            document, object_pairs_hook=_unique_object, parse_constant=_invalid_constant
        )
    statements = document.get("Statement") if isinstance(document, Mapping) else None
    if isinstance(statements, Mapping):
        return (statements,)
    if not isinstance(statements, (list, tuple)) or not statements:
        raise ValueError("missing or malformed policy statements")
    return statements


def document_access(document: object) -> Access:
    """Classify a mapping or JSON document, with yes taking precedence over unknown."""
    try:
        result: Access = "no"
        for statement in _statements(document):
            access = statement_access(statement)
            if access == "yes":
                return "yes"
            if access == "unknown":
                result = "unknown"
        return result
    except Exception:
        # Malformed JSON or an unreadable input container is not evidence of no grant.
        return "unknown"


def document_public_evidence(document: object) -> tuple[Access, bool]:
    """Return public status and whether it is definitively no with a scoped Allow.

    A Deny is not positive restriction evidence. A conditioned wildcard Allow
    is unknown; do not infer restriction from the mere presence of a condition.
    """
    try:
        result: Access = "no"
        scoped_allow = False
        for statement in _statements(document):
            public, scoped = _statement_public_evidence(statement)
            if public == "yes":
                return "yes", False
            if public == "unknown":
                result = "unknown"
            scoped_allow |= scoped
        return result, result == "no" and scoped_allow
    except Exception:
        return "unknown", False


def document_public(document: object) -> Access:
    """Classify public grants, with yes taking precedence over unknown."""
    return document_public_evidence(document)[0]
