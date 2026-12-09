"""Comparison of combined snapshot views."""

from datetime import UTC, datetime, timedelta

from drystone.core.evidence import EvidenceEntry
from drystone.project.compare import compare_snapshot_views, snapshot_entries_equal

NOW = datetime(2025, 1, 1, tzinfo=UTC)


def entry(key="demo/items", *, status="collected", data=None, collected_at=NOW):
    return EvidenceEntry(
        key=key,
        region="us-east-1",
        status=status,
        data=[] if data is None and status == "collected" else data,
        api_calls=("demo:ListItems",),
        error_code="Denied" if status == "access_denied" else None,
        error_message="no access" if status == "access_denied" else None,
        collected_at=collected_at,
    )


def view(*entries, name="snapshot"):
    return {(item.key, item.region): (item, name) for item in entries}


def test_public_entry_equality_matches_comparison_for_reordered_data():
    left = entry(data={"items": [1, 2]})
    right = entry(data={"items": [2, 1]})

    assert snapshot_entries_equal(left, right) is True
    assert compare_snapshot_views(view(left), view(right)).unchanged == ((left.key, left.region),)


def test_public_entry_equality_detects_status_and_data_changes():
    left = entry(data=[1])

    assert snapshot_entries_equal(left, entry(data=[2])) is False
    assert snapshot_entries_equal(left, entry(status="access_denied")) is False


def test_nested_reordered_lists_and_object_keys_are_unchanged():
    previous = view(entry(data={"items": [{"a": 1, "b": [1, 2]}, {"c": 3}]}))
    current = view(entry(data={"items": [{"c": 3}, {"b": [2, 1], "a": 1}]}))

    result = compare_snapshot_views(previous, current)

    assert result.unchanged == (("demo/items", "us-east-1"),)
    assert result.changed == ()


def test_changed_data_reports_data_flag_only():
    result = compare_snapshot_views(view(entry(data={"count": 1})), view(entry(data={"count": 2})))

    assert len(result.changed) == 1
    assert result.changed[0].pair == ("demo/items", "us-east-1")
    assert result.changed[0].data_changed is True
    assert result.changed[0].status_changed is False


def test_status_change_reports_status_flag():
    result = compare_snapshot_views(view(entry()), view(entry(status="access_denied")))

    assert len(result.changed) == 1
    assert result.changed[0].status_changed is True
    assert result.changed[0].data_changed is True


def test_status_changes_between_non_collected_outcomes_are_detected():
    old = entry(status="access_denied")
    new = old.model_copy(
        update={"status": "service_disabled", "error_code": None, "error_message": None}
    )

    result = compare_snapshot_views(view(old), view(new))

    assert result.changed[0].status_changed is True
    assert result.changed[0].data_changed is False


def test_changed_pairs_are_sorted_independent_of_view_insertion_order():
    previous = view(entry("demo/z", data=[1]), entry("demo/a", data=[1]))
    current = view(entry("demo/z", data=[2]), entry("demo/a", data=[2]))

    result = compare_snapshot_views(previous, current)

    assert tuple(change.pair for change in result.changed) == (
        ("demo/a", "us-east-1"),
        ("demo/z", "us-east-1"),
    )


def test_added_and_removed_pairs_are_sorted():
    previous = view(entry("demo/z"), entry("demo/m"))
    current = view(entry("demo/a"), entry("demo/m"))

    result = compare_snapshot_views(previous, current)

    assert result.added == (("demo/a", "us-east-1"),)
    assert result.removed == (("demo/z", "us-east-1"),)
    assert result.unchanged == (("demo/m", "us-east-1"),)


def test_timestamp_and_snapshot_provenance_do_not_change_entry():
    result = compare_snapshot_views(
        view(entry(), name="older"),
        view(entry(collected_at=NOW + timedelta(days=1)), name="newer"),
    )

    assert result.unchanged == (("demo/items", "us-east-1"),)
    assert result.changed == ()


def test_duplicate_items_in_lists_are_not_discarded():
    result = compare_snapshot_views(view(entry(data=[1, 1])), view(entry(data=[1, 2])))

    assert result.changed[0].data_changed is True


def test_json_types_remain_distinct():
    result = compare_snapshot_views(view(entry(data=[True])), view(entry(data=[1])))

    assert result.changed[0].data_changed is True
