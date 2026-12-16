import pytest

from drystone.core.evidence import save_snapshot
from drystone.logbook.store import append, read_logbook
from drystone.phases.progress import ProgressError, start_phase
from tests.core.test_evidence import make_snapshot
from tests.phases.test_progress import _phase


def readable_full(project):
    save_snapshot(make_snapshot(), project / "snapshots" / "full")
    append(project, {"type": "snapshot_collected", "snapshot": "full", "kind": "full"})


def test_first_phase_starts_without_snapshot(tmp_path):
    assert start_phase(tmp_path, "phase-1", phases=(_phase(),)).entry.type == "phase_started"


def test_phase_three_starts_without_phase_one_and_warns(tmp_path):
    readable_full(tmp_path)
    started = start_phase(tmp_path, "phase-3")
    assert started.entry.type == "phase_started"
    assert ("phase-1", "1.3") in started.earlier_required_open
    assert not any(
        entry.phase_id == "phase-1"
        for entry in read_logbook(tmp_path).entries
        if hasattr(entry, "phase_id")
    )


@pytest.mark.parametrize("number", range(2, 10))
def test_every_later_phase_needs_readable_full_snapshot(tmp_path, number):
    with pytest.raises(ProgressError) as error:
        start_phase(tmp_path, f"phase-{number}")
    message = str(error.value)
    assert f"phase {number} requires a readable full snapshot" in message
    assert "confirm regions" in message.lower()
    assert "1.3" in message
    assert "captur" in message.lower()
    assert "regiones" in message.lower()
