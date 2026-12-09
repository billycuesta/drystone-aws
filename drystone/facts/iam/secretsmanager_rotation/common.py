"""Pure parsing and classification of Secrets Manager rotation evidence."""

import re
from collections.abc import Mapping
from datetime import UTC, datetime


def fields(secret: Mapping, details: Mapping) -> tuple[dict, str | None]:
    """Inventory is authoritative for fields it contains; detail confirms omissions."""
    arn = secret.get("ARN")
    record = details.get(arn)
    merged = dict(secret)
    error = None
    if isinstance(record, Mapping):
        if record.get("Status") == "collected" and isinstance(record.get("Data"), Mapping):
            for key, value in record["Data"].items():
                merged.setdefault(key, value)
            merged["_confirmed"] = True
        elif record.get("Status") != "collected":
            error = str(record.get("Status"))
    return merged, error


def unknown(field: str, record: Mapping, error: str | None) -> bool:
    return field not in record and not record.get("_confirmed") and error is not None


def enabled(record: Mapping, error: str | None) -> bool | None:
    if unknown("RotationEnabled", record, error):
        return None
    if "RotationEnabled" not in record and not record.get("_confirmed"):
        return None
    return record.get("RotationEnabled") is True


def date(value: object) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo else None


def schedule_days(expression: object) -> float | None:
    """Recognize AWS rate expressions and fixed-day monthly cron schedules.

    Unknown cron forms are not guessed: callers emit NOT_EVALUATED.
    Monthly schedules use the longest possible calendar gap (31 days/month).
    """
    if not isinstance(expression, str):
        return None
    match = re.fullmatch(r"rate\(\s*(\d+)\s+(day|days|hour|hours)\s*\)", expression.strip(), re.I)
    if match:
        count = int(match[1])
        if count <= 0:
            return None
        return count / 24 if match[2].lower().startswith("hour") else float(count)
    match = re.fullmatch(
        r"cron\(\s*\d+\s+\d+\s+(\d+)\s+(\*|\*/\d+)\s+\?\s+\*\s*\)",
        expression.strip(),
        re.I,
    )
    if match:
        day = int(match[1])
        months = 1 if match[2] == "*" else int(match[2][2:])
        if not 1 <= day <= 28 or not 1 <= months <= 12:
            return None
        dates = [
            datetime(y, m, day, tzinfo=UTC)
            for y in range(2024, 2033)
            for m in range(1, 13)
            if (m - 1) % months == 0
        ]
        return max((b - a).days for a, b in zip(dates, dates[1:], strict=False)) if dates else None
    return None
