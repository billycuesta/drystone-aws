import pytest

from drystone.facts.iam.secretsmanager_options import OptionError, positive_int, string_list


@pytest.mark.parametrize(
    ("options", "default", "expected"),
    [({}, 7, 7), ({"count": 1}, 7, 1), ({"count": 36500}, 1, 36500)],
    ids=["default", "minimum", "maximum"],
)
def test_positive_int_accepts_valid_values(options, default, expected):
    assert positive_int(options, "count", default) == expected


@pytest.mark.parametrize("value", [True, False, 0, -1, 36501, 1.5, "2", None])
def test_positive_int_rejects_invalid_values(value):
    with pytest.raises(
        OptionError,
        match=r"count must be a positive integer no greater than 36500",
    ):
        positive_int({"count": value}, "count", 1)


@pytest.mark.parametrize(
    ("options", "default", "expected"),
    [
        ({}, ("default",), ("default",)),
        ({"regions": [" us-east-1 ", "eu-west-1"]}, (), ("us-east-1", "eu-west-1")),
        ({"regions": ("us-east-1",)}, (), ("us-east-1",)),
    ],
    ids=["default", "strips-list-items", "accepts-tuple"],
)
def test_string_list_accepts_and_normalizes_values(options, default, expected):
    assert string_list(options, "regions", default) == expected


@pytest.mark.parametrize(
    "value",
    [None, "us-east-1", [], (), [""], ["   "], ["us-east-1", 1]],
    ids=[
        "none",
        "not-a-sequence",
        "empty-list",
        "empty-tuple",
        "empty-string",
        "blank",
        "non-string",
    ],
)
def test_string_list_rejects_invalid_shapes_and_items(value):
    with pytest.raises(
        OptionError,
        match=r"regions must be a non-empty list of non-empty strings",
    ):
        string_list({"regions": value}, "regions", ("us-east-1",))


def test_string_list_rejects_duplicates_after_stripping_whitespace():
    with pytest.raises(OptionError, match=r"regions must not contain duplicate strings"):
        string_list({"regions": ["us-east-1", " us-east-1 "]}, "regions", ())


def test_option_error_is_a_value_error():
    assert issubclass(OptionError, ValueError)
