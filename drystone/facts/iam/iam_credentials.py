"""Small validators and field helpers for IAM credential-report rows."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from drystone.facts.iam.inactivity import parse_credential_date

KEY_SLOTS = ("1", "2")
ROOT_USER = "<root_account>"
UNUSABLE_ROW_SUMMARY = (
    "Could not review this credential report entry: the row is not an object with a user name."
)
DUPLICATE_ROW_SUMMARY = "Could not review this user: duplicate credential report rows."


@dataclass(frozen=True, slots=True)
class CredentialRows:
    """Usable credential-report rows, plus the entries that could not be judged.

    The report is a container of per-user entities, so an unusable row is that row's
    problem alone. ``unusable`` carries the position-qualified id of every row that is
    not an object with a user name, and ``duplicated`` the user names that appear more
    than once, whose rows are all dropped: reporting one of two conflicting rows would
    silently pick a winner.
    """

    rows: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    unusable: tuple[tuple[int, str], ...] = ()
    duplicated: tuple[str, ...] = ()


def unidentified_credential_row_id(position: int) -> str:
    """Position-qualified resource id for one unusable row, so ids stay unique."""
    return f"unidentified-credential-row-{position}"


def unusable_credential_entries(report: CredentialRows) -> tuple[tuple[str, str], ...]:
    """``(resource_id, annotation)`` pairs the caller must report as MANUAL."""
    return tuple((resource_id, UNUSABLE_ROW_SUMMARY) for _, resource_id in report.unusable) + tuple(
        (username, DUPLICATE_ROW_SUMMARY) for username in report.duplicated
    )


def report_bool(row: Mapping[str, Any], field: str) -> bool:
    """Parse AWS credential-report boolean strings without truthiness shortcuts."""
    value = row.get(field)
    if isinstance(value, str):
        value = value.casefold()
    if value is True or value == "true":
        return True
    if value is False or value == "false":
        return False
    raise ValueError(f"credential report field {field!r} must be 'true' or 'false'")


def active_key_slots(row: Mapping[str, Any]) -> tuple[str, ...]:
    """Return active credential-report access-key slot numbers."""
    return tuple(slot for slot in KEY_SLOTS if report_bool(row, f"access_key_{slot}_active"))


def credential_report_rows(data: Any) -> CredentialRows:
    """Index credential-report rows by user, without letting one row sink the check.

    Only the container is strict: a ``data`` that is not a list cannot be judged at all.
    Row-level damage is collected instead of raised, because raising turned the whole
    check into one account-level NOT_EVALUATED and stopped reporting every other user.
    The annotation text names no user, so an unreadable report cannot carry IAM user
    names into a crash report.
    """
    if not isinstance(data, (list, tuple)):
        raise TypeError("iam/credential_report data must be a list of row objects")
    rows: dict[str, Mapping[str, Any]] = {}
    unusable: list[tuple[int, str]] = []
    duplicated: list[str] = []
    for position, row in enumerate(data):
        if not isinstance(row, Mapping) or not isinstance(row.get("user"), str) or not row["user"]:
            unusable.append((position, unidentified_credential_row_id(position)))
            continue
        username = row["user"]
        if username in rows or username in duplicated:
            # Both rows are ignored: keeping either would be an unannounced choice.
            rows.pop(username, None)
            if username not in duplicated:
                duplicated.append(username)
            continue
        rows[username] = row
    return CredentialRows(rows=rows, unusable=tuple(unusable), duplicated=tuple(duplicated))


def credential_last_used_date(value: Any, field: str) -> datetime | None:
    """Parse a last-use field using AWS credential-report sentinel semantics.

    AWS documents ``password_last_used=no_information`` for a password with no
    recorded use and ``password_last_used=N/A`` when there is no password.
    For ``access_key_N_last_used_date``, ``N/A`` means no key, never used, or no
    use data since tracking began. Callers scope these fields to enabled
    credentials first; consequently ``N/A`` for an enabled password is
    inconsistent and rejected. See AWS credential-report documentation:
    https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html

    Any non-date value outside the field-specific sentinels is malformed.
    """
    if not isinstance(value, str):
        raise ValueError(f"credential report field {field!r} must be a date or AWS sentinel")

    if field == "password_last_used":
        if value == "no_information":
            return None
        if value == "N/A":
            raise ValueError("password_last_used='N/A' means no password is present")
    elif field in {"access_key_1_last_used_date", "access_key_2_last_used_date"}:
        if value == "N/A":
            return None
    else:
        raise ValueError(f"unsupported credential report last-use field {field!r}")

    parsed = parse_credential_date(value)
    if parsed is None:
        raise ValueError(f"invalid sentinel {value!r} for credential report field {field!r}")
    return parsed
