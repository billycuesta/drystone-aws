import pytest

from drystone.facts.iam.password_policy import evaluate_password_policy


@pytest.mark.parametrize(
    ("value", "expected", "summary"),
    [
        (
            6,
            True,
            "Password policy PasswordReusePrevention is 6; requirement is at least 5 previous "
            "passwords.",
        ),
        (
            4,
            False,
            "Password policy PasswordReusePrevention is 4; expected at least 5 previous passwords.",
        ),
        (
            "6",
            False,
            "Password policy PasswordReusePrevention is '6'; expected at least 5 previous "
            "passwords.",
        ),
        (
            True,
            False,
            "Password policy PasswordReusePrevention is True; expected at least 5 previous "
            "passwords.",
        ),
    ],
    ids=["above-threshold", "below-threshold", "wrong-type", "bool-is-not-an-int"],
)
def test_password_reuse_threshold(value, expected, summary):
    result = evaluate_password_policy(
        {"configured": True, "policy": {"PasswordReusePrevention": value}},
        field="PasswordReusePrevention",
        threshold=5,
    )

    assert result == (expected, summary)


@pytest.mark.parametrize(
    ("value", "expected", "summary"),
    [
        (
            90,
            True,
            "Password policy MaxPasswordAge is 90; requirement is 1-90 days.",
        ),
        (
            91,
            False,
            "Password policy MaxPasswordAge is 91; expected 1-90 days.",
        ),
    ],
    ids=["at-threshold", "above-threshold"],
)
def test_max_password_age_threshold(value, expected, summary):
    assert evaluate_password_policy(
        {"configured": True, "policy": {"MaxPasswordAge": value}},
        field="MaxPasswordAge",
        threshold=90,
    ) == (expected, summary)


def test_missing_field_fails_with_missing_value_summary():
    assert evaluate_password_policy(
        {"configured": True, "policy": {}},
        field="PasswordReusePrevention",
        threshold=5,
    ) == (
        False,
        "Password policy PasswordReusePrevention is None; expected at least 5 previous passwords.",
    )


@pytest.mark.parametrize(
    "field",
    [
        "RequireSymbols",
        "RequireUppercaseCharacters",
        "RequireLowercaseCharacters",
        "RequireNumbers",
    ],
)
@pytest.mark.parametrize(
    ("value", "expected"),
    [(True, True), (False, False), (1, False)],
    ids=["true", "false", "integer-is-not-bool"],
)
def test_boolean_policy_fields_require_literal_true(field, value, expected):
    passed, summary = evaluate_password_policy(
        {"configured": True, "policy": {field: value}}, field=field, threshold=1
    )

    assert passed is expected
    assert summary == (
        f"Password policy {field} is True; requirement is true."
        if expected
        else f"Password policy {field} is {value!r}; expected true."
    )


@pytest.mark.parametrize("data", [None, [], "not a mapping"])
def test_non_mapping_password_policy_input_raises_type_error(data):
    with pytest.raises(
        TypeError, match="iam/password_policy must contain a boolean configured field"
    ):
        evaluate_password_policy(data, field="PasswordReusePrevention", threshold=5)


def test_non_boolean_configured_field_raises_type_error():
    with pytest.raises(
        TypeError, match="iam/password_policy must contain a boolean configured field"
    ):
        evaluate_password_policy(
            {"configured": "true"}, field="PasswordReusePrevention", threshold=5
        )


def test_non_mapping_configured_policy_raises_type_error():
    with pytest.raises(
        TypeError, match="configured password policy evidence must include a policy object"
    ):
        evaluate_password_policy(
            {"configured": True, "policy": []}, field="PasswordReusePrevention", threshold=5
        )
