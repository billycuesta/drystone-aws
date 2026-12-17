"""Automatic review reads the newest full snapshot and declares any other citation."""

from datetime import timedelta

import pytest

from drystone.core.evidence import EvidenceEntry
from drystone.logbook.citations import SnapshotCitation
from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from drystone.mcp.phase_review import current_full_snapshot, stale_citations
from tests.mcp.test_confirm import call_text
from tests.mcp.test_phase_review_return1 import audit
from tests.mcp.test_reading import NOW, save_full_snapshot
from tests.project.test_project_store import make_project


def evidence(marker):
    return EvidenceEntry(
        key="demo/items",
        region="global",
        status="collected",
        data={"synthetic": marker},
        api_calls=("demo:ListItems",),
        collected_at=NOW,
    )


def finding_args(snapshot):
    return {
        "phase_id": "phase-1",
        "item_id": "1.1",
        "title": "Synthetic observation",
        "description": "Synthetic evidence requires auditor review",
        "severity": "low",
        "citations": [{"snapshot": snapshot, "key": "demo/items", "region": "global"}],
    }


def two_full_snapshots(tmp_path, language):
    directory, server = audit(tmp_path, language=language)
    project = make_project(language=language)
    older = save_full_snapshot(
        directory, project, [evidence("old")], started_at=NOW - timedelta(days=1)
    )
    newer = save_full_snapshot(directory, project, [evidence("new")], started_at=NOW)
    return directory, server, older, newer


@pytest.mark.parametrize("language", ["en", "es"])
def test_review_uses_newest_full_snapshot_and_declares_an_older_citation(tmp_path, language):
    directory, server, older, newer = two_full_snapshots(tmp_path, language)
    assert current_full_snapshot(read_logbook(directory)) == newer
    notice = engine_text("review.citation_not_current", language, snapshots=older, current=newer)
    used = engine_text("review.snapshot_used", language, snapshot=newer)
    summary = call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert used in summary and notice not in summary
    current = call_text(server, "review_finding_propose", finding_args(newer))
    assert "H-1" in current and notice not in current
    previous = call_text(server, "review_finding_propose", finding_args(older))
    assert "H-2" in previous and notice in previous
    assert notice in call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    proposal = read_logbook(directory).findings()["H-2"].proposal
    assert notice in proposal.description
    assert proposal.citations[0].snapshot == older


@pytest.mark.parametrize("language", ["en", "es"])
def test_stale_citation_helper_is_silent_for_the_current_snapshot(tmp_path, language):
    directory, _, older, newer = two_full_snapshots(tmp_path, language)
    view = read_logbook(directory)
    current = SnapshotCitation(snapshot=newer, key="demo/items", region="global")
    previous = SnapshotCitation(snapshot=older, key="demo/items", region="global")
    assert stale_citations(view, [current], language) is None
    assert stale_citations(view, [], language) is None
    notice = stale_citations(view, [previous], language)
    assert older in notice and newer in notice
