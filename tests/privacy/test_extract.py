"""Privacy package extraction tests."""

from __future__ import annotations

import pytest

from drystone.crash.gate import PrivacyLeakError as CrashPrivacyLeakError
from drystone.crash.gate import privacy_gate as crash_privacy_gate
from drystone.crash.redact import Redactor as CrashRedactor
from drystone.privacy import PrivacyLeakError, Redactor, privacy_gate


def test_privacy_package_exports_crash_compatible_names() -> None:
    redactor = Redactor()
    assert redactor.redact("arn:aws:iam::123456789012:role/Admin") == (
        "arn:aws:iam::<ACCOUNT_1>:role/<ROLE_1>"
    )
    assert PrivacyLeakError is CrashPrivacyLeakError
    assert privacy_gate is crash_privacy_gate
    assert Redactor is CrashRedactor


def test_privacy_gate_error_mentions_outgoing_text() -> None:
    with pytest.raises(PrivacyLeakError, match="outgoing text: account-id"):
        privacy_gate("123456789012")
