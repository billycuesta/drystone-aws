from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from drystone.logbook.store import append, claim_status, dependents, read_logbook


def finding(tmp_path: Path):
    path = tmp_path / "live" / "basis.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("observed basis", encoding="utf-8")
    return append(
        tmp_path,
        {
            "type": "finding",
            "title": "Basis",
            "severity": "low",
            "verification": "verified",
            "affected_resources": [],
            "description": "d",
            "rationale": "r",
            "citations": [{"path": "live/basis.txt"}],
            "reproduction_steps": [],
            "recommendation": "r",
            "status": "open",
            "phase_id": "1",
            "item_id": "1.1",
            "severity_change_condition": "c",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )


def hypothesis(text, finding_id, dependencies=()):
    return {
        "type": "hypothesis",
        "statement": text,
        "indications": [],
        "unconfirmed": "unknown",
        "confirm_by": "check the evidence",
        "finding_ids": [finding_id],
        "phase_id": "1",
        "item_id": "1.1",
        "depends_on": dependencies,
        "origin": "auditor",
        "confirmed_by_auditor": True,
    }


@given(size=st.integers(min_value=2, max_value=10), seed=st.integers(min_value=0, max_value=10000))
@settings(max_examples=30, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_random_dependency_graphs_are_acyclic_and_refutation_propagates_exactly(
    tmp_path, size, seed
):
    (tmp_path / "logbook.jsonl").unlink(missing_ok=True)
    basis = finding(tmp_path)
    entries = []
    # Edges point only to earlier entries; no append can introduce a cycle.
    for index in range(size):
        dependencies = tuple(
            entries[prior].id
            for prior in range(index)
            if ((seed + index * 17 + prior * 31) % 5) == 0
        )
        entries.append(append(tmp_path, hypothesis(f"hypothesis-{index}", basis.id, dependencies)))

    # Check the public graph view itself, independently of the construction order.
    view = read_logbook(tmp_path)
    for entry in entries:
        assert entry.id not in dependents(view, entry.id)

    root = entries[seed % size]
    expected = set()
    for candidate in entries:
        cursor = list(candidate.depends_on)
        visited = set()
        while cursor:
            dependency = cursor.pop()
            if dependency in visited:
                continue
            visited.add(dependency)
            current = next(item for item in entries if item.id == dependency)
            cursor.extend(current.depends_on)
        if root.id in visited:
            expected.add(candidate.id)

    append(
        tmp_path,
        {
            "type": "amendment",
            "target_id": root.id,
            "reason": "refuted by new evidence",
            "changes": {"status": "refuted"},
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    view = read_logbook(tmp_path)
    assert set(dependents(view, root.id)) == expected
    assert not claim_status(view, root.id).valid
    for candidate in entries:
        status = claim_status(view, candidate.id)
        assert status.needs_correction is (candidate.id in expected)
