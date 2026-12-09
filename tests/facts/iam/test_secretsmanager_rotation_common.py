from datetime import UTC, datetime

import pytest

from drystone.facts.iam.secretsmanager_rotation.common import (
    date,
    enabled,
    fields,
    schedule_days,
    unknown,
)


def test_fields_preserves_inventory_and_fills_missing_values_from_collected_details():
    secret = {"ARN": "secret-arn", "RotationEnabled": False, "Name": "inventory"}
    details = {
        "secret-arn": {
            "Status": "collected",
            "Data": {"RotationEnabled": True, "Name": "detail", "LastRotatedDate": "now"},
        }
    }

    record, error = fields(secret, details)

    assert record == {
        "ARN": "secret-arn",
        "RotationEnabled": False,
        "Name": "inventory",
        "LastRotatedDate": "now",
        "_confirmed": True,
    }
    assert error is None


def test_fields_with_missing_details_returns_inventory_without_confirmation():
    secret = {"ARN": "missing-secret", "Name": "inventory"}

    record, error = fields(secret, {})

    assert record == secret
    assert "_confirmed" not in record
    assert error is None


def test_fields_reports_non_collected_detail_status():
    record, error = fields(
        {"ARN": "secret-arn"}, {"secret-arn": {"Status": "error", "Data": {"Key": "value"}}}
    )

    assert record == {"ARN": "secret-arn"}
    assert error == "error"


@pytest.mark.parametrize(
    ("field", "record", "error", "expected"),
    [
        ("RotationEnabled", {}, "error", True),
        ("RotationEnabled", {"RotationEnabled": False}, "error", False),
        ("RotationEnabled", {"_confirmed": True}, "error", False),
        ("RotationEnabled", {}, None, False),
    ],
    ids=["missing-with-error", "present", "confirmed", "no-error"],
)
def test_unknown_classifies_missing_unconfirmed_fields(field, record, error, expected):
    assert unknown(field, record, error) is expected


@pytest.mark.parametrize(
    ("record", "error", "expected"),
    [
        ({"RotationEnabled": True}, None, True),
        ({"RotationEnabled": False}, None, False),
        ({"RotationEnabled": "true", "_confirmed": True}, None, False),
        ({}, "error", None),
        ({}, None, None),
        ({"_confirmed": True}, None, False),
    ],
    ids=[
        "enabled",
        "disabled",
        "truthy-string",
        "unknown-with-error",
        "missing",
        "confirmed-missing",
    ],
)
def test_enabled_classifies_known_and_unknown_values(record, error, expected):
    assert enabled(record, error) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (datetime(2026, 10, 8, 12, tzinfo=UTC), datetime(2026, 10, 8, 12, tzinfo=UTC)),
        ("2026-10-08T12:00:00Z", datetime(2026, 10, 8, 12, tzinfo=UTC)),
        ("2026-10-08T14:00:00+02:00", datetime(2026, 10, 8, 12, tzinfo=UTC)),
        (datetime(2026, 10, 8, 12), None),
        ("2026-10-08T12:00:00", None),
        ("not-a-date", None),
        (None, None),
    ],
    ids=[
        "aware-datetime",
        "zulu",
        "offset-to-utc",
        "naive-datetime",
        "naive-string",
        "malformed",
        "missing",
    ],
)
def test_date_normalizes_aware_values_to_utc(value, expected):
    assert date(value) == expected


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("rate(1 day)", 1.0),
        ("RATE(2 days)", 2.0),
        ("rate(6 hours)", 0.25),
        ("cron(0 0 1 * ? *)", 31),
        ("cron(0 0 1 */2 ? *)", 62),
        ("rate(0 days)", None),
        ("rate(1 month)", None),
        ("cron(0 0 31 * ? *)", None),
        ("not a schedule", None),
        (None, None),
    ],
    ids=[
        "days",
        "case-insensitive",
        "hours",
        "monthly",
        "every-other-month",
        "zero",
        "unsupported-unit",
        "invalid-day",
        "malformed",
        "missing",
    ],
)
def test_schedule_days_recognizes_supported_rates_and_cron(expression, expected):
    assert schedule_days(expression) == expected
