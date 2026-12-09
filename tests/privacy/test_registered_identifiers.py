"""Registered client identifier redaction tests."""

from __future__ import annotations

import re

from hypothesis import given
from hypothesis import strategies as st

from drystone.privacy import Redactor


def test_register_replaces_bare_values_and_restores_placeholders() -> None:
    redactor = Redactor()
    assert redactor.register("ROLE", "AdminRole") == "<ROLE_1>"
    assert redactor.redact("role AdminRole failed") == "role <ROLE_1> failed"
    assert redactor.restore("use <ROLE_1>") == "use AdminRole"
    assert redactor.known_identifiers() == ("<ROLE_1>",)


def test_register_ignores_empty_and_tiny_values() -> None:
    redactor = Redactor()
    assert redactor.register("ROLE", "") == ""
    assert redactor.register("ROLE", "ab") == ""
    assert redactor.redact("ab") == "ab"
    assert redactor.known_identifiers() == ()


def test_registered_values_are_longest_first_inside_tokens() -> None:
    redactor = Redactor()
    redactor.register("ROLE", "Admin")
    redactor.register("ROLE", "AdminRole")
    assert redactor.redact("Admin AdminRole SuperAdminRole") == "<ROLE_1> <ROLE_2> Super<ROLE_2>"
    assert redactor.redact("AdminRoleAdmin") == "<ROLE_2><ROLE_1>"


def test_registered_long_names_match_every_position_and_round_trip() -> None:
    redactor = Redactor()
    redactor.register("RESOURCE", "prod-N00")
    redactor.register("RESOURCE", "ROLEX")
    text = "prod-N00x xprod-N00 xprod-N00y prod-N00prod-N00 ab-ROLEX-9 7ROLEXz!"
    output = redactor.redact(text)
    assert output == (
        "<RESOURCE_1>x x<RESOURCE_1> x<RESOURCE_1>y "
        "<RESOURCE_1><RESOURCE_1> ab-<RESOURCE_2>-9 7<RESOURCE_2>z!"
    )
    assert redactor.restore(output) == text
    assert redactor.redact(output) == output


def test_long_secret_spans_remain_intact_before_registered_numeric_substrings() -> None:
    redactor = Redactor()
    placeholder = redactor.register("RESOURCE", "0000")
    numeric_secret = "0" * 100
    base64_like_secret = "Ab01+/" * 17
    redactor.register("RESOURCE", "Ab01")

    assert redactor.redact(f"{numeric_secret} {base64_like_secret}") == ("[REDACTED] [REDACTED]")
    short_text = "x0000y 0000 Ab01z"
    output = redactor.redact(short_text)
    assert output == f"x{placeholder}y {placeholder} <RESOURCE_2>z"
    assert redactor.restore(output) == short_text


def test_three_character_names_only_match_whole_tokens_and_tiny_names_are_ignored() -> None:
    redactor = Redactor()
    assert redactor.register("RESOURCE", "N00") == "<RESOURCE_1>"
    assert redactor.register("RESOURCE", "ab") == ""
    text = "N00 0N00 N00x xN00 ab-N00-9 ab"
    output = redactor.redact(text)
    assert output == "<RESOURCE_1> 0N00 N00x xN00 ab-<RESOURCE_1>-9 ab"
    assert redactor.restore(output) == text


def test_long_0n00_wins_over_short_n00_inside_alphanumeric_tokens() -> None:
    redactor = Redactor()
    redactor.register("RESOURCE", "N00")
    redactor.register("RESOURCE", "0N00")
    text = "N00 0N00 x0N00y N00x xN00"
    output = redactor.redact(text)

    assert output == "<RESOURCE_1> <RESOURCE_2> x<RESOURCE_2>y N00x xN00"
    assert redactor.restore(output) == text


def test_registered_names_touching_existing_placeholders_round_trip() -> None:
    redactor = Redactor()
    redactor.register("RESOURCE", "ROLEX")
    redactor.register("ROLE", "<USER_1>")
    redactor.register("USER", "alice")
    text = "ROLEX<USER_1>alice <UNKNOWN_9>ROLEX <USER_1>"
    output = redactor.redact(text)
    assert output == "<RESOURCE_1><ROLE_1><USER_1> <UNKNOWN_9><RESOURCE_1> <ROLE_1>"
    assert redactor.restore(output) == text
    # A previously issued placeholder is inert, even next to a registered name.
    assert redactor.redact("ROLEX<RESOURCE_1>") == "<RESOURCE_1><RESOURCE_1>"


def test_registered_values_match_case_insensitively_and_restore_canonical_value() -> None:
    redactor = Redactor()
    redactor.register("ROLE", "AdminRole")

    output = redactor.redact("is adminrole risky?")

    assert output == "is <ROLE_1> risky?"
    assert redactor.restore(output) == "is AdminRole risky?"


def test_registered_values_are_found_inside_arns_paths_and_json_escaped_text() -> None:
    redactor = Redactor()
    redactor.register("ROLE", "AdminRole")
    redactor.register("RESOURCE", "team/shared")
    text = (
        "arn:aws:iam::123456789012:role/AdminRole "
        "/evidence/AdminRole/result.json "
        '{"path": "team\\/shared"}'
    )
    output = redactor.redact(text)
    assert "AdminRole" not in output
    assert "team" not in output
    assert output == (
        "arn:aws:iam::<ACCOUNT_1>:role/<ROLE_1> "
        "/evidence/<ROLE_1>/result.json "
        '{"path": "<RESOURCE_1>"}'
    )


def test_restore_is_single_pass_and_unknown_placeholders_are_inert() -> None:
    redactor = Redactor()
    redactor.register("ROLE", "<USER_1>")
    redactor.register("USER", "alice")
    assert redactor.restore("<ROLE_1> <ROLE_99> <USER_1>") == "<USER_1> <ROLE_99> alice"


IDENTIFIER = st.from_regex(r"[A-Z][A-Za-z0-9_-]{2,20}", fullmatch=True)
# Preserve the original uppercase head, mixed-case/digit/underscore/hyphen tail,
# and maximum length of 21; split only at the matching-rule threshold.
LONG_IDENTIFIER = st.from_regex(r"[A-Z][A-Za-z0-9_-]{3,20}", fullmatch=True)
SHORT_IDENTIFIER = st.from_regex(r"[A-Z][A-Za-z0-9_-]{2}", fullmatch=True)
TEXT_PART = st.text(
    alphabet=tuple('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-/.:{}[]"'),
    max_size=80,
)
# Arbitrary context can contain independent IP/account/path/secret masks, or a
# differently cased occurrence of the identifier that restores canonically.
ROUND_TRIP_CONTEXT = st.text(alphabet=" ;,!?()", max_size=80)


@given(LONG_IDENTIFIER, TEXT_PART, TEXT_PART)
def test_registered_long_values_never_appear_in_redacted_output(
    identifier: str, prefix: str, suffix: str
) -> None:
    redactor = Redactor()
    redactor.register("RESOURCE", identifier)
    output = redactor.redact(
        prefix + "x" + identifier + "y " + identifier + " 0" + identifier + "9 " + suffix
    )
    assert identifier not in output


@given(SHORT_IDENTIFIER, TEXT_PART, TEXT_PART)
def test_registered_short_values_never_remain_as_whole_tokens(
    identifier: str, prefix: str, suffix: str
) -> None:
    redactor = Redactor()
    redactor.register("RESOURCE", identifier)
    output = redactor.redact(
        prefix + "x" + identifier + "y " + identifier + " 0" + identifier + "9 " + suffix
    )
    whole_token = re.compile(
        rf"(?<![A-Za-z0-9]){re.escape(identifier)}(?![A-Za-z0-9])", re.IGNORECASE
    )
    assert whole_token.search(output) is None


@given(IDENTIFIER, ROUND_TRIP_CONTEXT, ROUND_TRIP_CONTEXT)
def test_restore_redact_round_trips_without_placeholder_lookalikes(
    identifier: str, prefix: str, suffix: str
) -> None:
    text = prefix + " " + identifier + " " + suffix
    redactor = Redactor()
    redactor.register("RESOURCE", identifier)
    assert redactor.restore(redactor.redact(text)) == text


@given(IDENTIFIER, TEXT_PART, TEXT_PART)
def test_registered_identifier_redaction_is_idempotent(
    identifier: str, prefix: str, suffix: str
) -> None:
    redactor = Redactor()
    redactor.register("RESOURCE", identifier)
    once = redactor.redact(prefix + " " + identifier + " " + suffix)
    assert redactor.redact(once) == once


@given(st.data())
def test_registered_identifier_random_case_flips_redact_and_restore_canonical(
    data: st.DataObject,
) -> None:
    original = "AdminRole"
    flipped = "".join(data.draw(st.sampled_from((char.lower(), char.upper()))) for char in original)
    redactor = Redactor()
    redactor.register("ROLE", original)

    output = redactor.redact(f"principal {flipped}")

    assert flipped not in output
    assert output == "principal <ROLE_1>"
    assert redactor.restore(output) == "principal AdminRole"


def test_registered_uuid_is_tokenised_while_unregistered_uuids_stay_intact() -> None:
    redactor = Redactor()
    key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"
    other = "aaaabbbb-cccc-dddd-eeee-ffff00001111"
    placeholder = redactor.register("RESOURCE", key_id)

    text = redactor.redact(f"key {key_id} and request {other}")

    assert key_id not in text
    assert placeholder in text
    assert other in text
