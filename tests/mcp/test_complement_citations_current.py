"""Complements of the current full snapshot are current; older captures are still declared."""

from datetime import timedelta

import pytest

from drystone.core.evidence import EvidenceEntry
from drystone.logbook.citations import SnapshotCitation
from drystone.logbook.store import read_logbook
from drystone.mcp.i18n import engine_text
from drystone.mcp.phase_review import stale_citations
from tests.mcp.test_confirm import call_text
from tests.mcp.test_phase_review_return1 import audit
from tests.mcp.test_reading import NOW, save_full_snapshot
from tests.mcp.test_review_snapshot_selection import finding_args
from tests.project.test_project_store import make_project


def evidence(marker, collected_at):
    return EvidenceEntry(
        key="demo/items",
        region="global",
        status="collected",
        data={"synthetic": marker},
        api_calls=("demo:ListItems",),
        collected_at=collected_at,
    )


def capture(directory, project, marker, started_at, **kwargs):
    return save_full_snapshot(
        directory,
        project,
        [evidence(marker, started_at)],
        started_at=started_at,
        **kwargs,
    )


def captures(tmp_path, language):
    directory, server = audit(tmp_path, language=language)
    project = make_project(language=language)
    day_before = NOW - timedelta(days=1)
    older = capture(directory, project, "old", day_before)
    older_complement = capture(
        directory,
        project,
        "older-complement",
        day_before + timedelta(minutes=5),
        kind="complement",
        parent=older,
    )
    newer = capture(directory, project, "new", NOW)
    complement = capture(
        directory,
        project,
        "complement",
        NOW + timedelta(minutes=5),
        kind="complement",
        parent=newer,
    )
    inventory = capture(
        directory, project, "inventory", NOW + timedelta(minutes=10), kind="inventory"
    )
    names = {
        "older": older,
        "older_complement": older_complement,
        "newer": newer,
        "complement": complement,
        "inventory": inventory,
    }
    return directory, server, names


@pytest.mark.parametrize("language", ["en", "es"])
def test_complement_of_current_full_snapshot_is_not_stale(tmp_path, language):
    directory, server, names = captures(tmp_path, language)
    cited = [SnapshotCitation(snapshot=names["complement"], key="demo/items", region="global")]
    assert stale_citations(read_logbook(directory), cited, language) is None
    proposed = call_text(server, "review_finding_propose", finding_args(names["complement"]))
    notice = engine_text(
        "review.citation_not_current",
        language,
        snapshots=names["complement"],
        current=names["newer"],
    )
    assert "H-1" in proposed and notice not in proposed
    assert notice not in read_logbook(directory).findings()["H-1"].proposal.description


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("name_key", ["older", "older_complement", "inventory"])
def test_older_or_non_full_captures_still_raise_the_notice(tmp_path, language, name_key):
    directory, _, names = captures(tmp_path, language)
    cited = [SnapshotCitation(snapshot=names[name_key], key="demo/items", region="global")]
    notice = stale_citations(read_logbook(directory), cited, language)
    assert notice == engine_text(
        "review.citation_not_current",
        language,
        snapshots=names[name_key],
        current=names["newer"],
    )
