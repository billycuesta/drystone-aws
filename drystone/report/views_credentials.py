"""Chosen readable views for items 4.6 (credential age) and 4.7 (inactive identities).

Each view reads the fact its item page is built from and formats it into table rows. Cell values
are written here, never taken from page text. A threshold breach is written as Yes in a warning
pill; every other cell is plain text.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from drystone.mcp.i18n import engine_text
from drystone.project.models import ProjectLanguage
from drystone.report import readable as _readable
from drystone.report.blocks import ToneCell

_SLOTS = ("1", "2")


def _fact(facts: Mapping[str, Any], name: str) -> Any:
    """The stored fact whose name matches, whether or not its module path is included."""
    for key, value in facts.items():
        if key == name or key.rpartition(":")[2] == name:
            return value
    return None


def _text(key: str, language: ProjectLanguage, **values: object) -> str:
    return engine_text(key, language, **values)


def _recorded(block: Any) -> bool:
    return isinstance(block, Mapping) and block.get("status") == "recorded"


def _use_cell(block: Any, language: ProjectLanguage) -> str:
    """A last-use cell: the date, or the reason there is none."""
    if not isinstance(block, Mapping):
        return _text("report.view.status.unknown", language)
    status = str(block.get("status", ""))
    if status == "recorded":
        return str(block["date"])[:10]
    if status.startswith("no recorded use"):
        return _text("report.view.use.none", language)
    if status == "not applicable":
        return _readable.EMPTY
    return _text("report.view.status.unknown", language)


def _days_cell(block: Any) -> str:
    return str(block["days_ago"]) if _recorded(block) else _readable.EMPTY


def _over_cell(block: Any, language: ProjectLanguage) -> _readable.TableCell:
    if not _recorded(block):
        return _readable.EMPTY
    if block.get("over_age_threshold") is True:
        return ToneCell(text=_text("report.table.yes", language), tone="warning")
    return _text("report.table.no", language)


def _name_cell(value: Any, language: ProjectLanguage) -> str:
    return _readable._cell(str(value), language)


def _table(
    caption: str,
    headers: Sequence[str],
    rows: list[tuple[_readable.TableCell, ...]],
    row_cap: int,
) -> _readable.ReadableTable:
    return _readable.ReadableTable(caption, tuple(headers), tuple(rows[:row_cap]), len(rows))


def credential_age_view(
    facts: Mapping[str, Any], language: ProjectLanguage, row_cap: int
) -> tuple[_readable.ReadableTable, ...]:
    """Item 4.6: one row per credential (password, key 1, key 2) of each user."""
    credentials = _fact(facts, "credentials")
    users = credentials.get("users") if isinstance(credentials, Mapping) else None
    if not isinstance(users, Mapping) or not users:
        return ()
    rows: list[tuple[_readable.TableCell, ...]] = []
    for user, state in users.items():
        if not isinstance(state, Mapping):
            continue
        name = _name_cell(user, language)
        enabled = state.get("console_password_enabled")
        if enabled is True:
            status = _text("report.view.status.enabled", language)
        elif enabled is False:
            status = _text("report.view.status.disabled", language)
        else:
            status = _text("report.view.status.unknown", language)
        age = state.get("password_age")
        rows.append(
            (
                name,
                _text("report.view.credential.password", language),
                status,
                _text("report.view.use.not_collected", language),
                _days_cell(age),
                _over_cell(age, language),
            )
        )
        slots = state.get("report_key_slots")
        for slot in _SLOTS:
            info = slots.get(slot) if isinstance(slots, Mapping) else None
            info = info if isinstance(info, Mapping) else {}
            active = info.get("status") == "active"
            if active:
                status = _text("report.view.status.active", language)
            elif info.get("status") == "inactive":
                status = _text("report.view.status.inactive", language)
            else:
                status = _text("report.view.status.unknown", language)
            rotation = info.get("last_rotation") if active else None
            rows.append(
                (
                    name,
                    _text("report.view.credential.key", language, slot=slot),
                    status,
                    _use_cell(info.get("last_use"), language) if active else _readable.EMPTY,
                    _days_cell(rotation),
                    _over_cell(rotation, language),
                )
            )
    headers = (
        _text("report.view.col.user", language),
        _text("report.view.col.credential", language),
        _text("report.view.col.status", language),
        _text("report.view.col.last_use", language),
        _text("report.view.col.age", language),
        _text("report.view.col.over", language),
    )
    caption = _text("report.view.caption.credentials", language)
    return (_table(caption, headers, rows, row_cap),)


def _unused(
    uses: Sequence[Any], language: ProjectLanguage
) -> tuple[_readable.TableCell, _readable.TableCell]:
    """Days unused (since the latest recorded use) and whether that exceeds the threshold."""
    recorded = [use for use in uses if _recorded(use)]
    if recorded:
        latest = min(recorded, key=lambda use: use["days_ago"])
        return _days_cell(latest), _over_cell(latest, language)
    if any(str(use.get("status", "")).startswith("no recorded use") for use in uses):
        return _text("report.view.use.none", language), _readable.EMPTY
    return _readable.EMPTY, _readable.EMPTY


def _user_row(
    entry: Mapping[str, Any], language: ProjectLanguage
) -> tuple[_readable.TableCell, ...]:
    password = entry.get("password")
    console = password.get("last_use") if isinstance(password, Mapping) else None
    keys: list[Any] = []
    slots = entry.get("access_key_slots")
    for slot in slots.values() if isinstance(slots, Mapping) else ():
        if isinstance(slot, Mapping) and slot.get("active") is True:
            if isinstance(slot.get("last_use"), Mapping):
                keys.append(slot["last_use"])
    recorded_keys = [use for use in keys if _recorded(use)]
    if recorded_keys:
        key_cell = _use_cell(min(recorded_keys, key=lambda use: use["days_ago"]), language)
    else:
        key_cell = _use_cell(keys[0], language) if keys else _readable.EMPTY
    console_cell = _use_cell(console, language) if isinstance(console, Mapping) else _readable.EMPTY
    days, over = _unused([use for use in (console, *keys) if isinstance(use, Mapping)], language)
    return (
        _name_cell(entry.get("name"), language),
        _text("report.view.type.user", language),
        console_cell,
        key_cell,
        days,
        over,
    )


def _role_row(
    entry: Mapping[str, Any], language: ProjectLanguage
) -> tuple[_readable.TableCell, ...]:
    # A role has no console password or keys; its own last use is the only signal.
    days, over = _unused([entry["last_use"]], language)
    return (
        _name_cell(entry.get("name"), language),
        _text("report.view.type.role", language),
        _readable.EMPTY,
        _readable.EMPTY,
        days,
        over,
    )


def inactive_identities_view(
    facts: Mapping[str, Any], language: ProjectLanguage, row_cap: int
) -> tuple[_readable.ReadableTable, ...]:
    """Item 4.7: one row per IAM user or role, with its recorded last uses."""
    identities = _fact(facts, "identities")
    if not isinstance(identities, Mapping):
        return ()
    rows: list[tuple[_readable.TableCell, ...]] = []
    for entry in identities.get("users") or ():
        if isinstance(entry, Mapping):
            rows.append(_user_row(entry, language))
    for entry in identities.get("roles") or ():
        if isinstance(entry, Mapping) and isinstance(entry.get("last_use"), Mapping):
            rows.append(_role_row(entry, language))
    if not rows:
        return ()
    headers = (
        _text("report.view.col.identity", language),
        _text("report.view.col.type", language),
        _text("report.view.col.console_use", language),
        _text("report.view.col.key_use", language),
        _text("report.view.col.unused", language),
        _text("report.view.col.over", language),
    )
    caption = _text("report.view.caption.identities", language)
    return (_table(caption, headers, rows, row_cap),)
