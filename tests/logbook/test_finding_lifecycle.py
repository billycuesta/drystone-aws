from concurrent.futures import ThreadPoolExecutor

import pytest

from drystone.logbook.models import LogbookError
from drystone.logbook.store import append, read_logbook
from tests.logbook.test_logbook import _finding_payload, evidence


def proposal(**changes):
    return {
        "type": "proposed_finding",
        "phase_id": "phase-1",
        "item_id": "1.1",
        "title": "Potential observation",
        "description": "Check against the account",
        "severity": "medium",
        **changes,
    }


def acceptance(finding_id, **changes):
    return {
        **_finding_payload(),
        "finding_id": finding_id,
        "phase_id": "phase-1",
        "item_id": "1.1",
        **changes,
    }


def test_finding_lifecycle_keeps_proposal_and_acceptance_in_one_log(tmp_path):
    evidence(tmp_path)
    first = append(tmp_path, proposal())
    before = (tmp_path / "logbook.jsonl").read_bytes()
    accepted = append(tmp_path, acceptance(first.finding_id))
    second = append(tmp_path, proposal(title="Another proposal"))

    assert (first.finding_id, second.finding_id) == ("H-1", "H-2")
    assert (tmp_path / "logbook.jsonl").read_bytes().startswith(before)
    view = read_logbook(tmp_path)
    assert view.entries == (first, accepted, second)
    assert view.findings()["H-1"].proposal == first
    assert view.findings()["H-1"].accepted == accepted
    assert view.findings()["H-2"].accepted is None


def test_write_refuses_unlinked_duplicate_and_wrong_scope_acceptance(tmp_path):
    evidence(tmp_path)
    with pytest.raises(LogbookError, match="no proposed finding"):
        append(tmp_path, acceptance("H-1"))
    first = append(tmp_path, proposal())
    with pytest.raises(LogbookError, match="scope"):
        append(tmp_path, acceptance(first.finding_id, item_id="1.2"))
    accepted = append(tmp_path, acceptance(first.finding_id))
    with pytest.raises(LogbookError, match="already accepted"):
        append(tmp_path, acceptance(first.finding_id))
    with pytest.raises(LogbookError, match="writer-owned"):
        append(tmp_path, proposal(finding_id="H-1"))
    assert read_logbook(tmp_path).entries == (first, accepted)


def test_concurrent_proposals_allocate_distinct_ids(tmp_path):
    with ThreadPoolExecutor(max_workers=4) as pool:
        entries = list(pool.map(lambda _: append(tmp_path, proposal()), range(8)))
    assert {entry.finding_id for entry in entries} == {f"H-{n}" for n in range(1, 9)}
    assert list(read_logbook(tmp_path).findings()) == [f"H-{n}" for n in range(1, 9)]
