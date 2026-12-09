"""Mixed logbook append and amendment replay invariants."""

from uuid import uuid4

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from drystone.logbook.store import append, read_logbook

EVENTS = st.lists(
    st.tuples(
        st.sampled_from(("note", "lead", "scope", "change", "retract")),
        st.text(max_size=20),
        st.integers(min_value=0, max_value=100),
    ),
    min_size=1,
    max_size=20,
)


def _payload(kind, text):
    base = {
        "origin": "auditor",
        "confirmed_by_auditor": True,
        "text": text,
    }
    if kind == "lead":
        return {"type": "lead", **base}
    if kind == "scope":
        return {"type": "scope_decision", **base}
    return {"type": "note", **base}


@settings(suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(EVENTS)
def test_mixed_appends_and_amendments_replay_deterministically(tmp_path, events):
    directory = tmp_path / uuid4().hex
    directory.mkdir()
    originals = []
    expected_text = {}
    expected_retracted = {}
    for kind, text, target_index in events:
        if kind in ("note", "lead", "scope") or not originals:
            entry = append(directory, _payload(kind, text))
            originals.append(entry)
            expected_text[entry.id] = text
            expected_retracted[entry.id] = False
            continue
        target = originals[target_index % len(originals)]
        is_retraction = kind == "retract"
        append(
            directory,
            {
                "type": "amendment",
                "target_id": target.id,
                "reason": "property update",
                "origin": "auditor",
                "confirmed_by_auditor": True,
                **({"retracted": True} if is_retraction else {"changes": {"text": text}}),
            },
        )
        if is_retraction:
            expected_retracted[target.id] = True
        else:
            expected_text[target.id] = text

    first, second = read_logbook(directory), read_logbook(directory)
    assert first == second
    assert [entry.seq for entry in first.entries] == list(range(1, len(events) + 1))
    assert len(first.current) == len(originals)
    assert {item.entry.id for item in first.current} == {entry.id for entry in originals}
    for item in first.current:
        assert item.entry.text == expected_text[item.entry.id]
        assert item.retracted is expected_retracted[item.entry.id]
