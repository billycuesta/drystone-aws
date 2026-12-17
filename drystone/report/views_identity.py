"""Chosen readable views for item 4.2 (identity inventory) and item 4.4 (console users and MFA).

Each view reads the fact its item page was read from and returns plain cells, except an
administrator without MFA in 4.2, whose MFA cell is a danger pill. Item 4.4 has no admin status,
so it has no pill. A fact that is missing or malformed falls back to the generic table, so a view
never invents rows.
"""

from collections.abc import Mapping
from typing import Any

from drystone.mcp.i18n import engine_text
from drystone.project.models import ProjectLanguage
from drystone.report import readable as _readable
from drystone.report.blocks import ToneCell

IDENTITIES_FACT = "drystone.facts.iam.identities:identities"
AUTHENTICATION_FACT = "drystone.facts.iam.authentication:authentication"
_CLASS_KEYS = {"person": "person", "service": "service", "third party": "third_party"}
_INVENTORY_COLUMNS = ("user", "type", "console", "mfa", "active_keys", "admin", "direct_policies")
_MFA_COLUMNS = ("user", "console", "mfa")


def _label(key: str, language: ProjectLanguage) -> str:
    return engine_text(f"report.view.{key}", language)


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _records(fact: object, field: str) -> list[Mapping[str, Any]] | None:
    records = _mapping(fact).get(field)
    if not isinstance(records, list) or not all(isinstance(r, Mapping) for r in records):
        return None
    return records


def _name(value: object) -> str:
    text = _readable._text(value) if isinstance(value, str) else ""
    return text or _readable.EMPTY


def _class(value: object, language: ProjectLanguage) -> str:
    key = _CLASS_KEYS.get(value) if isinstance(value, str) else None
    return _label(f"class.{key}", language) if key else _readable.EMPTY


def _active_keys(slots: object) -> str:
    # The count is shown only when every key slot is known; a partial count would mislead.
    flags = [_mapping(slot).get("active") for slot in _mapping(slots).values()]
    if not flags or not all(isinstance(flag, bool) for flag in flags):
        return _readable.EMPTY
    return str(sum(flags))


def _mfa_cell(user: Mapping[str, Any], language: ProjectLanguage) -> _readable.TableCell:
    """The MFA state; an administrator without MFA (exactly False) is a danger pill."""
    cell = _readable._cell(user.get("mfa_active"), language)
    if user.get("mfa_active") is False and user.get("administrative_policy_attached") is True:
        return ToneCell(text=cell, tone="danger")
    return cell


def _inventory_row(
    user: Mapping[str, Any], language: ProjectLanguage
) -> tuple[_readable.TableCell, ...]:
    return (
        _name(user.get("name")),
        _class(user.get("proposed_class"), language),
        _readable._cell(_mapping(user.get("password")).get("enabled"), language),
        _mfa_cell(user, language),
        _active_keys(user.get("access_key_slots")),
        _readable._cell(user.get("administrative_policy_attached"), language),
        _readable._cell(user.get("direct_policies_present"), language),
    )


def _inventory(
    facts: Mapping[str, Any], language: ProjectLanguage, row_cap: int
) -> tuple[_readable.ReadableTable, ...]:
    users = _records(facts.get(IDENTITIES_FACT), "users")
    if users is None:
        return _readable.generic_tables(facts, language, row_cap)
    headers = tuple(_label(f"col.{column}", language) for column in _INVENTORY_COLUMNS)
    rows = tuple(_inventory_row(user, language) for user in users[:row_cap])
    caption = _label("caption.inventory", language)
    return (_readable.ReadableTable(caption, headers, rows, len(users)),)


def _mfa(
    facts: Mapping[str, Any], language: ProjectLanguage, row_cap: int
) -> tuple[_readable.ReadableTable, ...]:
    users = _mapping(facts.get(AUTHENTICATION_FACT)).get("users")
    if not isinstance(users, Mapping) or not all(
        isinstance(user, Mapping) for user in users.values()
    ):
        return _readable.generic_tables(facts, language, row_cap)
    headers = tuple(_label(f"col.{column}", language) for column in _MFA_COLUMNS)
    rows = tuple(
        (
            _name(name),
            _readable._cell(_mapping(user).get("console_password_enabled"), language),
            _readable._cell(_mapping(user).get("mfa_active"), language),
        )
        for name, user in list(users.items())[:row_cap]
    )
    caption = _label("caption.mfa", language)
    return (_readable.ReadableTable(caption, headers, rows, len(users)),)


IDENTITY_VIEWS: dict[str, _readable.ViewBuilder] = {"4.2": _inventory, "4.4": _mfa}
