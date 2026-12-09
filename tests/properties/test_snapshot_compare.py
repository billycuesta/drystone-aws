"""Snapshot comparison partition and reversal properties."""

from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from drystone.core.evidence import EvidenceEntry
from drystone.project.compare import compare_snapshot_views

JSON = st.recursive(
    st.none() | st.booleans() | st.integers(min_value=-10, max_value=10) | st.text(max_size=8),
    lambda values: (
        st.lists(values, max_size=4)
        | st.dictionaries(st.text(min_size=1, max_size=8), values, max_size=4)
    ),
    max_leaves=12,
)
PAIRS = [(f"demo/key_{i}", region) for i in range(4) for region in ("global", "us-east-1")]


@st.composite
def views(draw):
    values = draw(
        st.dictionaries(st.sampled_from(PAIRS), st.tuples(st.booleans(), JSON), max_size=6)
    )
    result = {}
    for (key, region), (collected, data) in values.items():
        result[(key, region)] = (
            EvidenceEntry(
                key=key,
                region=region,
                status="collected" if collected else "access_denied",
                data=(data if data is not None else {}) if collected else None,
                api_calls=("demo:ListItems",),
                error_code=None if collected else "Denied",
                error_message=None if collected else "no access",
                collected_at=datetime(2025, 1, 1, tzinfo=UTC),
            ),
            "snapshot",
        )
    return result


@given(views())
def test_view_compared_with_itself_is_all_unchanged(view):
    comparison = compare_snapshot_views(view, view)

    assert comparison.unchanged == tuple(sorted(view))
    assert comparison.changed == comparison.added == comparison.removed == ()


@given(views(), views())
def test_comparison_is_symmetric_and_swaps_additions_with_removals(previous, current):
    forward = compare_snapshot_views(previous, current)
    reverse = compare_snapshot_views(current, previous)

    assert forward.added == reverse.removed
    assert forward.removed == reverse.added
    assert forward.unchanged == reverse.unchanged
    assert tuple(
        (change.pair, change.status_changed, change.data_changed) for change in forward.changed
    ) == tuple(
        (change.pair, change.status_changed, change.data_changed) for change in reverse.changed
    )
    assert set(forward.added + forward.removed + forward.unchanged) | {
        change.pair for change in forward.changed
    } == set(previous) | set(current)
