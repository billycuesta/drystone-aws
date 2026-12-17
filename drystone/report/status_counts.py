"""Known numbers from the saved status, so that a correct count is not a foreign number.

Read-only. The numbers come from the same sources the status tools read: the phase summary
(summarize_phase, as phase_status does) and the current snapshot (the sources snapshot_status
counts: collected entries, gaps, and the confirmed regions of the project). Nothing is written.
"""

from collections.abc import Iterable
from pathlib import Path

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.phases.models import Phase
from drystone.phases.progress import summarize_phase
from drystone.project.snapshots import current_snapshot


def status_text(directory: Path, phases: Iterable[Phase], regions: Iterable[str]) -> str:
    """One line per number: phase count, then resolved and total required per phase, then the
    collected count, the gap count and the confirmed region count of the current snapshot.
    Returns an empty string when the saved status cannot be read; the comment check still runs.
    """
    scope = list(phases)
    try:
        view = read_logbook(directory)
        lines = [str(len(scope))]
        for phase in scope:
            summary = summarize_phase(phase.id, view, directory)
            lines.append(str(summary.resolved_required))
            lines.append(str(summary.total_required))
        snapshot = current_snapshot(directory)
        statuses = [] if snapshot is None else [entry.status for entry, _ in snapshot.values()]
    except (OSError, ValueError):
        return ""
    lines.append(str(sum(s is CollectionStatus.collected for s in statuses)))
    lines.append(str(sum(s is not CollectionStatus.collected for s in statuses)))
    lines.append(str(len(tuple(regions))))
    return "\n".join(lines)
