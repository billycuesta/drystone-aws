"""Derive the phase 4 password policy and credential ages from a stored snapshot."""

from collections import Counter
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.iam.iam_credentials import (
    KEY_SLOTS,
    ROOT_USER,
    credential_last_used_date,
    credential_report_rows,
    report_bool,
    unusable_credential_entries,
)
from drystone.facts.iam.inactivity import (
    DEFAULT_INACTIVITY_DAYS,
    age_in_days,
    parse_credential_date,
)
from drystone.facts.iam.password_policy import PASSWORD_POLICY_KEY

_REPORT = "iam/credential_report"
_KEYS = "iam/access_key_last_used"
_SOURCES = (PASSWORD_POLICY_KEY, _REPORT, _KEYS)
_POLICY_FLAGS = (
    "RequireLowercaseCharacters",
    "RequireUppercaseCharacters",
    "RequireNumbers",
    "RequireSymbols",
    "ExpirePasswords",
)
_Row = Mapping[str, Any]


def _password_policy(entry: EvidenceEntry | None, gaps: list[str]) -> dict:
    fields: dict[str, bool | int] = {}
    if entry is None:
        return {"status": "unavailable", "fields": fields}
    data = entry.data
    if not isinstance(data, Mapping) or type(data.get("configured")) is not bool:
        gaps.append("Malformed password policy: expected a boolean configured field.")
    elif not data["configured"]:
        if "policy" not in data:
            return {"status": "absent", "fields": fields}
        gaps.append("The configured flag and the presence of a policy object disagree.")
    elif not isinstance(policy := data.get("policy"), Mapping):
        gaps.append("Malformed password policy: expected a policy object.")
    else:
        for name in (*_POLICY_FLAGS, "AllowUsersToChangePassword", "HardExpiry"):
            if name not in policy and name not in _POLICY_FLAGS:
                continue
            value = policy.get(name)
            if type(value) is bool:
                fields[name] = value
            else:
                gaps.append(f"Missing or malformed {name}: expected a boolean.")
        for name, minimum, maximum, required in (
            ("MinimumPasswordLength", 6, 128, True),
            ("PasswordReusePrevention", 0, 24, False),
            ("MaxPasswordAge", 0, 1095, fields.get("ExpirePasswords") is True),
        ):
            if not required and name not in policy:
                continue
            value = policy.get(name)
            if type(value) is int and minimum <= value <= maximum:
                fields[name] = value
            else:
                gaps.append(
                    f"Missing or malformed {name}: expected an integer {minimum}–{maximum}."
                )
        if (
            "ExpirePasswords" in fields
            and "MaxPasswordAge" in fields
            and fields["ExpirePasswords"] != (fields["MaxPasswordAge"] > 0)
        ):
            gaps.append("ExpirePasswords and MaxPasswordAge disagree.")
    return {"status": "malformed" if gaps else "configured", "fields": fields}


def _age(date: datetime, collected_at: datetime) -> dict:
    days = age_in_days(collected_at, date)
    return {
        "status": "recorded",
        "date": date.isoformat(),
        "days_ago": days,
        "over_age_threshold": days > DEFAULT_INACTIVITY_DAYS,
    }


def _dated_field(
    row: _Row, field: str, collected_at: datetime, subject: str, gaps: list[str]
) -> dict:
    try:
        if field.endswith("_last_used_date"):
            date = credential_last_used_date(row.get(field), field)
            if date is None:
                return {"status": "no recorded use"}
        elif field == "LastUsedDate" and field in row and row[field] is None:
            return {"status": "no recorded use"}
        else:
            date = parse_credential_date(row.get(field))
        if date is not None:
            return _age(date, collected_at)
    except (ValueError, OverflowError):
        pass
    gaps.append(f"{subject}: missing or malformed {field} or date later than collection.")
    return {"status": "unknown"}


def _report_rows(entry: EvidenceEntry | None, gaps: list[str]) -> Mapping[str, _Row] | None:
    if entry is None:
        return None
    try:
        report = credential_report_rows(entry.data)
    except TypeError:
        gaps.append("Malformed credential report: expected a list of rows.")
        return None
    for user, reason in unusable_credential_entries(report):
        if user != ROOT_USER:
            gaps.append(f"{user}: {reason}")
    return {user: row for user, row in report.rows.items() if user != ROOT_USER}


def _report_flag(row: _Row, field: str, user: str, gaps: list[str]) -> bool | None:
    try:
        return report_bool(row, field)
    except ValueError:
        gaps.append(f"{user}: missing or malformed {field}: expected true or false.")
        return None


def _report_credentials(
    row: _Row, user: str, collected_at: datetime, gaps: list[str]
) -> tuple[bool | None, dict, dict[str, dict]]:
    console = _report_flag(row, "password_enabled", user, gaps)
    if console is True:
        password_age = _dated_field(row, "password_last_changed", collected_at, user, gaps)
    else:
        password_age = {"status": "not applicable" if console is False else "unknown"}

    slots = {}
    for slot in KEY_SLOTS:
        prefix = f"access_key_{slot}"
        active = _report_flag(row, f"{prefix}_active", user, gaps)
        if active is True:
            slots[slot] = {
                "status": "active",
                "last_rotation": _dated_field(
                    row, f"{prefix}_last_rotated", collected_at, user, gaps
                ),
                "last_use": _dated_field(row, f"{prefix}_last_used_date", collected_at, user, gaps),
            }
        else:
            slots[slot] = {"status": "inactive" if active is False else "unknown"}
    return console, password_age, slots


def _listed_keys(
    entry: EvidenceEntry | None, gaps: list[str]
) -> tuple[dict[str, list[dict]] | None, set[str], bool]:
    """Index active keys, tracking which users' lists could be incomplete."""
    if entry is None:
        return None, set(), False
    if not isinstance(entry.data, (list, tuple)):
        gaps.append("Malformed access key evidence: expected a list of rows.")
        return None, set(), False

    rows = []
    incomplete_users: set[str] = set()
    incomplete_listing = False
    listed: dict[str, list[dict]] = {}
    for position, row in enumerate(entry.data):
        user = row.get("UserName") if isinstance(row, Mapping) else None
        if not isinstance(user, str) or not user:
            gaps.append(f"Malformed access key row at position {position}: expected a user name.")
            incomplete_listing = True
        elif user != ROOT_USER:
            listed.setdefault(user, [])
            key_id = row.get("AccessKeyId")
            if not isinstance(key_id, str) or not key_id:
                gaps.append(f"{user}: missing or malformed AccessKeyId at position {position}.")
                incomplete_users.add(user)
            else:
                rows.append((user, key_id, row, position))

    counts = Counter(key_id for _, key_id, _, _ in rows)
    for key_id, count in sorted(counts.items()):
        if count > 1:
            # Do not echo duplicated access key IDs in diagnostics.
            positions = ", ".join(
                str(position) for _, ident, _, position in rows if ident == key_id
            )
            gaps.append(f"Duplicate AccessKeyId in rows {positions}; those rows were ignored.")
    for user, key_id, row, position in sorted(rows, key=lambda item: (item[0], item[1])):
        if counts[key_id] > 1:
            incomplete_users.add(user)
            continue
        status = row.get("Status")
        if status == "Inactive":
            continue
        if status != "Active":
            gaps.append(f"{user}: missing or malformed Status at position {position}.")
            incomplete_users.add(user)
            continue
        subject = f"{user}, access key row {position}"
        listed[user].append(
            {
                "access_key_id": key_id,
                # IAM does not rotate a key in place: CreateDate dates this key's issuance.
                "last_rotation": _dated_field(row, "CreateDate", entry.collected_at, subject, gaps),
                "last_use": _dated_field(row, "LastUsedDate", entry.collected_at, subject, gaps),
            }
        )
    return listed, incomplete_users, incomplete_listing


def _agreement(*flags: bool | None) -> bool | None:
    known = {flag for flag in flags if flag is not None}
    return next(iter(known)) if len(known) == 1 else None


def _at_least(count: int, complete: bool, threshold: int) -> bool | None:
    return True if count >= threshold else False if complete else None


def credentials(entries: Mapping[str, EvidenceEntry]) -> dict:
    """Return the JSON-ready credentials fact for points 4.5 and 4.6.

    Pass the stored global entries keyed by evidence key. ``password_policy``
    comes from ``iam/password_policy``; console, password age and numbered slots
    come from ``iam/credential_report``; listed keys come from
    ``iam/access_key_last_used``. The two key observations are never joined by
    slot: the credential report does not identify its keys and can be up to four
    hours old. Age is elapsed whole days as of each entry's ``collected_at``.
    An explicitly unrecorded last use does not prove the key was never used.
    Flags are true, false or null (insufficient or conflicting evidence). No
    identity class or policy verdict is inferred. ``evidence_keys`` includes
    stored failures for citation; ``gaps`` explains unavailable or partial data.
    """
    gaps: dict[str, list[str]] = {key: [] for key in _SOURCES}
    stored = {
        key: entries[key] for key in _SOURCES if key in entries and entries[key].region == "global"
    }
    collected = {}
    for key in _SOURCES:
        entry = stored.get(key)
        if entry is None:
            gaps[key].append("Evidence not collected.")
        elif entry.status is not CollectionStatus.collected:
            gaps[key].append(f"Evidence unavailable: {entry.status.value}.")
        else:
            collected[key] = entry

    policy = _password_policy(collected.get(PASSWORD_POLICY_KEY), gaps[PASSWORD_POLICY_KEY])
    report = _report_rows(collected.get(_REPORT), gaps[_REPORT])
    listing, incomplete_users, incomplete_listing = _listed_keys(collected.get(_KEYS), gaps[_KEYS])
    users = {}
    for user in sorted(set(report or ()) | set(listing or ())):
        row = report.get(user) if report is not None else None
        console, password_age, slots = None, {"status": "unknown"}, None
        if row is not None:
            console, password_age, slots = _report_credentials(
                row, user, collected[_REPORT].collected_at, gaps[_REPORT]
            )
        elif report is not None:
            gaps[_REPORT].append(f"{user}: no usable credential report row for the listed user.")

        listed = listing.get(user, []) if listing is not None else None
        report_count = sum(slot["status"] == "active" for slot in (slots or {}).values())
        report_complete = slots is not None and all(
            slot["status"] != "unknown" for slot in slots.values()
        )
        list_count = len(listed or ())
        list_complete = (
            listing is not None and not incomplete_listing and user not in incomplete_users
        )
        if (report_complete and list_count > report_count) or (
            list_complete and report_count > list_count
        ):
            for key in (_REPORT, _KEYS):
                gaps[key].append(
                    f"{user}: stored observations disagree on the number of active keys."
                )
        has_active_keys = _agreement(
            _at_least(report_count, report_complete, 1), _at_least(list_count, list_complete, 1)
        )
        users[user] = {
            "console_password_enabled": console,
            "password_age": password_age,
            "report_key_slots": slots,
            "listed_active_keys": listed,
            "two_active_keys": _agreement(
                _at_least(report_count, report_complete, 2), _at_least(list_count, list_complete, 2)
            ),
            "console_plus_active_keys": (
                False
                if has_active_keys is False
                else has_active_keys
                if console is True
                else console
            ),
        }

    return {
        "password_policy": policy,
        "users": users,
        "age_threshold_days": DEFAULT_INACTIVITY_DAYS,
        "evidence_keys": list(stored),
        "evidence_collected_at": {
            key: entry.collected_at.isoformat() for key, entry in collected.items()
        },
        "gaps": {key: reasons for key, reasons in gaps.items() if reasons},
    }
