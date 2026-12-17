"""Numeric ARN qualifiers are not names; numeric names in name positions are still masked."""

from drystone.mcp.reading import _collect_fact_names


def test_numeric_lambda_version_is_not_collected_as_a_name():
    names: set[str] = set()
    _collect_fact_names(
        {"Function": "arn:aws:lambda:us-east-1:123456789012:function:sample:1"}, names
    )
    assert "sample" in names
    assert "1" not in names


def test_numeric_ecs_revision_is_not_collected_as_a_name():
    names: set[str] = set()
    _collect_fact_names(
        {"Task": "arn:aws:ecs:us-east-1:123456789012:task-definition/sample:7"}, names
    )
    assert "sample" in names
    assert "7" not in names


def test_numeric_name_in_a_name_position_is_still_collected():
    names: set[str] = set()
    _collect_fact_names(
        {
            "Function": "arn:aws:lambda:us-east-1:123456789012:function:2",
            "User": "arn:aws:iam::123456789012:user/3",
            "Name": "4",
        },
        names,
    )
    assert {"2", "3", "4"} <= names
