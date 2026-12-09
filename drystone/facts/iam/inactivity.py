"""Deterministic age calculations for IAM credential activity checks."""

from datetime import UTC, datetime

# Shared default inactivity threshold; keep aligned with the accepted IAM catalog decision.
DEFAULT_INACTIVITY_DAYS = 90


def parse_credential_date(value: object) -> datetime | None:
    """Parse an AWS credential-report date; return None for its explicit N/A marker."""
    if value == "N/A":
        return None
    if not isinstance(value, str) or not value.strip() or value == "no_information":
        raise ValueError(f"invalid or unavailable credential-report date: {value!r}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid credential-report date: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"credential-report date must include a timezone: {value!r}")
    return parsed.astimezone(UTC)


def age_in_days(now: datetime, then: datetime) -> int:
    """Return elapsed whole days relative to the snapshot cutoff."""
    age = (now.astimezone(UTC) - then.astimezone(UTC)).days
    if age < 0:
        raise ValueError("credential timestamp is later than the snapshot finished_at")
    return age


def age_from_date_or_fallback(
    now: datetime, value: object, *, fallback: object | None = None
) -> tuple[int, bool]:
    """Age a credential date, using its creation date when never used."""
    parsed = (
        value
        if isinstance(value, datetime)
        else None
        if value is None
        else parse_credential_date(value)
    )
    never_used = parsed is None
    if never_used:
        parsed = (
            fallback
            if isinstance(fallback, datetime)
            else None
            if fallback is None
            else parse_credential_date(fallback)
        )
        if parsed is None:
            raise ValueError("credential creation timestamp is N/A")
    return age_in_days(now, parsed), never_used
