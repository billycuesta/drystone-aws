"""Exercise the pure credentials fact with synthetic, stored IAM evidence."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from drystone.core.evidence import EvidenceEntry
from drystone.facts.iam.credentials import credentials

POLICY = "iam/password_policy"
REPORT = "iam/credential_report"
KEYS = "iam/access_key_last_used"
REPORT_TIME = datetime(2026, 6, 1, 12, tzinfo=UTC)
KEYS_TIME = REPORT_TIME + timedelta(days=1)


def entry(key, data, *, status="collected", region="global"):
    failure = {"error_code": "AccessDenied", "error_message": "Denied"}
    return EvidenceEntry(
        key=key,
        region=region,
        data=data,
        status=status,
        collected_at=KEYS_TIME if key == KEYS else REPORT_TIME,
        api_calls=("iam:GetCredentialReport",),
        **(failure if status == "access_denied" else {}),
    )


def fact(*entries):
    result = credentials({item.key: item for item in entries})
    assert json.loads(json.dumps(result)) == result
    return result


def ago(days, *, at=REPORT_TIME):
    return (at - timedelta(days=days)).isoformat()


def row(user, **fields):
    return {
        "user": user,
        "password_enabled": "false",
        "access_key_1_active": "false",
        "access_key_2_active": "false",
        **fields,
    }


def key(user, key_id, *, created, used, status="Active"):
    return {
        "UserName": user,
        "AccessKeyId": key_id,
        "Status": status,
        "CreateDate": created,
        "LastUsedDate": used,
    }


@pytest.mark.parametrize("strong", [True, False], ids=["strong", "weak"])
def test_reports_policy_values_without_a_verdict(strong):
    policy = {
        "MinimumPasswordLength": 14 if strong else 8,
        "RequireLowercaseCharacters": True,
        "RequireUppercaseCharacters": strong,
        "RequireNumbers": strong,
        "RequireSymbols": strong,
        "ExpirePasswords": strong,
        "AllowUsersToChangePassword": True,
    }
    if strong:
        policy.update(PasswordReusePrevention=24, MaxPasswordAge=120, HardExpiry=False)
    result = fact(entry(POLICY, {"configured": True, "policy": policy}))

    assert result["password_policy"] == {"status": "configured", "fields": policy}
    assert result["age_threshold_days"] == 90
    assert result["evidence_keys"] == [POLICY]
    assert POLICY not in result["gaps"]


def test_absent_policy_is_an_observation_not_an_evidence_gap():
    result = fact(entry(POLICY, {"configured": False}))

    assert result["password_policy"] == {"status": "absent", "fields": {}}
    assert POLICY not in result["gaps"]
    assert result["evidence_keys"] == [POLICY]


@pytest.mark.parametrize(
    ("evidence", "status", "fragment"),
    [
        ((), "unavailable", "not collected"),
        ((entry(POLICY, None, status="access_denied"),), "unavailable", "access_denied"),
        ((entry(POLICY, [], region="us-east-1"),), "unavailable", "not collected"),
        ((entry(POLICY, {"configured": "false"}),), "malformed", "configured"),
        ((entry(POLICY, {"configured": True, "policy": []}),), "malformed", "policy object"),
        (
            (entry(POLICY, {"configured": False, "policy": {"MinimumPasswordLength": 14}}),),
            "malformed",
            "disagree",
        ),
    ],
)
def test_unavailable_or_malformed_policy_is_not_absent(evidence, status, fragment):
    result = fact(*evidence)

    assert result["password_policy"] == {"status": status, "fields": {}}
    assert fragment in " ".join(result["gaps"][POLICY])


def test_partial_policy_preserves_collected_values_and_calls_out_bad_fields():
    policy = {
        "MinimumPasswordLength": 16,
        "RequireLowercaseCharacters": True,
        "RequireUppercaseCharacters": True,
        "RequireNumbers": 1,
        "RequireSymbols": False,
        "ExpirePasswords": True,
        "PasswordReusePrevention": True,
    }
    result = fact(entry(POLICY, {"configured": True, "policy": policy}))

    assert result["password_policy"] == {
        "status": "malformed",
        "fields": {
            k: v
            for k, v in policy.items()
            if k not in {"RequireNumbers", "PasswordReusePrevention"}
        },
    }
    assert all(
        field in " ".join(result["gaps"][POLICY])
        for field in ("RequireNumbers", "PasswordReusePrevention", "MaxPasswordAge")
    )


def test_contradictory_expiry_keeps_both_collected_values():
    policy = {
        "MinimumPasswordLength": 14,
        "RequireLowercaseCharacters": True,
        "RequireUppercaseCharacters": True,
        "RequireNumbers": True,
        "RequireSymbols": True,
        "ExpirePasswords": True,
        "MaxPasswordAge": 0,
    }
    result = fact(entry(POLICY, {"configured": True, "policy": policy}))

    assert result["password_policy"] == {"status": "malformed", "fields": policy}
    assert "disagree" in " ".join(result["gaps"][POLICY])


def test_ages_active_keys_and_console_against_each_entrys_saved_time():
    report = entry(
        REPORT,
        [
            row("zeta"),
            row("<root_account>", password_enabled="not inspected", access_key_1_active="true"),
            row(
                "alice",
                password_enabled="true",
                password_last_changed=ago(90.5),
                access_key_1_active="true",
                access_key_1_last_rotated=ago(91),
                access_key_1_last_used_date=ago(90),
                access_key_2_active="true",
                access_key_2_last_rotated=ago(7),
                access_key_2_last_used_date="N/A",
            ),
        ],
    )
    keys = entry(
        KEYS,
        [
            key("alice", "key-b", created=ago(91), used=ago(91, at=KEYS_TIME)),
            key("alice", "key-a", created=ago(7), used=None),
            key("zeta", "old-key", created=ago(100), used=ago(99), status="Inactive"),
            key("<root_account>", "root-key", created="malformed", used=None),
        ],
    )
    result = fact(keys, report)

    assert result == fact(report, keys)
    assert result["evidence_keys"] == [REPORT, KEYS]
    assert result["evidence_collected_at"] == {
        REPORT: REPORT_TIME.isoformat(),
        KEYS: KEYS_TIME.isoformat(),
    }
    assert set(result["gaps"]) == {POLICY}
    assert list(result["users"]) == ["alice", "zeta"]
    alice, zeta = (result["users"][name] for name in ("alice", "zeta"))
    assert alice["console_password_enabled"] is True
    assert alice["password_age"] == {
        "status": "recorded",
        "date": ago(90.5),
        "days_ago": 90,
        "over_age_threshold": False,
    }
    assert alice["two_active_keys"] is True
    assert alice["console_plus_active_keys"] is True
    slots = alice["report_key_slots"]
    assert slots["1"]["last_rotation"]["days_ago"] == 91
    assert slots["1"]["last_rotation"]["over_age_threshold"] is True
    assert slots["1"]["last_use"]["days_ago"] == 90
    assert slots["1"]["last_use"]["over_age_threshold"] is False
    assert slots["2"]["last_rotation"]["days_ago"] == 7
    assert slots["2"]["last_use"] == {"status": "no recorded use"}
    first, second = alice["listed_active_keys"]
    assert first["access_key_id"] == "key-a"
    assert first["last_rotation"]["days_ago"] == 8
    assert first["last_rotation"]["over_age_threshold"] is False
    assert first["last_use"] == {"status": "no recorded use"}
    assert second["access_key_id"] == "key-b"
    assert second["last_rotation"]["days_ago"] == 92
    assert second["last_use"]["days_ago"] == 91
    assert second["last_use"]["over_age_threshold"] is True
    assert zeta["password_age"] == {"status": "not applicable"}
    assert zeta["listed_active_keys"] == []
    assert zeta["two_active_keys"] is zeta["console_plus_active_keys"] is False
    assert "never" not in json.dumps(result["users"]).casefold()
    assert "person" not in json.dumps(result["users"]).casefold()


def test_partial_report_keeps_valid_slots_and_does_not_guess_from_bad_dates():
    report = entry(
        REPORT,
        [
            row("duplicate"),
            row("duplicate"),
            {"arn": "no user"},
            row(
                "alice",
                password_enabled=True,
                password_last_changed="N/A",
                access_key_1_active=True,
                access_key_1_last_rotated=ago(-1),
                access_key_1_last_used_date="no_information",
                access_key_2_active="invalid",
            ),
        ],
    )
    result = fact(report)

    assert list(result["users"]) == ["alice"]
    alice = result["users"]["alice"]
    assert alice["listed_active_keys"] is None
    assert alice["password_age"] == {"status": "unknown"}
    assert alice["report_key_slots"]["1"] == {
        "status": "active",
        "last_rotation": {"status": "unknown"},
        "last_use": {"status": "unknown"},
    }
    assert alice["report_key_slots"]["2"] == {"status": "unknown"}
    assert alice["two_active_keys"] is None
    assert alice["console_plus_active_keys"] is True
    assert KEYS in result["gaps"]
    reasons = " ".join(result["gaps"][REPORT])
    for marker in (
        "duplicate",
        "unidentified-credential-row-2",
        "password_last_changed",
        "access_key_1_last_rotated",
        "access_key_1_last_used_date",
        "access_key_2_active",
    ):
        assert marker in reasons


def test_missing_report_does_not_hide_listed_keys_or_infer_a_console_password():
    listed = key("alice", "key-a", created=ago(10), used=None)
    del listed["LastUsedDate"]
    result = fact(entry(KEYS, [listed]))

    alice = result["users"]["alice"]
    assert alice["console_password_enabled"] is None
    assert alice["report_key_slots"] is None
    assert alice["console_plus_active_keys"] is None
    assert alice["two_active_keys"] is False
    assert alice["listed_active_keys"][0]["last_use"] == {"status": "unknown"}
    assert set(result["gaps"]) == {POLICY, REPORT, KEYS}
    assert "LastUsedDate" in " ".join(result["gaps"][KEYS])


def test_conflicting_sources_are_not_silently_combined_or_matched_by_slot():
    report = entry(REPORT, [row("alice", password_enabled=True, password_last_changed=ago(4))])
    keys = entry(KEYS, [key("alice", "key-a", created=ago(10), used=ago(4))])
    result = fact(report, keys)

    alice = result["users"]["alice"]
    assert alice["report_key_slots"]["1"]["status"] == "inactive"
    assert len(alice["listed_active_keys"]) == 1
    assert alice["console_plus_active_keys"] is None
    assert alice["two_active_keys"] is False
    for source in (REPORT, KEYS):
        assert "disagree" in " ".join(result["gaps"][source])


def test_malformed_report_and_ambiguous_key_listing_remain_gaps():
    first = key("alice", "shared", created=ago(10), used=ago(2))
    duplicate = key("bob", "shared", created=ago(1), used=None)
    usable = key("alice", "usable", created=ago(7), used=ago(6))
    result = fact(entry(REPORT, {}), entry(KEYS, [first, duplicate, usable, "invalid"]))

    alice = result["users"]["alice"]
    assert alice["two_active_keys"] is None
    assert [key["access_key_id"] for key in alice["listed_active_keys"]] == ["usable"]
    assert result["users"]["bob"]["two_active_keys"] is None
    assert REPORT in result["gaps"]
    assert len(result["gaps"][KEYS]) == 2


def test_successfully_collected_empty_sources_are_not_missing():
    result = fact(entry(REPORT, [row("<root_account>")]), entry(KEYS, []))

    assert result["users"] == {}
    assert set(result["gaps"]) == {POLICY}
