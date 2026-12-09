from drystone.phases.loader import get_phase


def test_phase_3_declares_the_reviewed_items_and_the_delivered_facts():
    phase = get_phase("phase-3")
    assert [item.id for item in phase.items] == [f"3.{n}" for n in range(1, 13)]
    assert [item.required for item in phase.items] == [True] * 9 + [False] * 3
    assert {item.id for item in phase.items if any(ref.facts for ref in item.evidence)} == {
        "3.1",
        "3.2",
        "3.3",
        "3.4",
        "3.5",
        "3.6",
        "3.7",
        "3.8",
        "3.9",
        "3.10",
        "3.11",
    }
    assert not phase.items[-1].evidence
