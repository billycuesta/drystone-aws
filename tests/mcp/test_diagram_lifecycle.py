"""Exercise diagram history, staleness and archiving over the MCP tool seam."""

from datetime import timedelta

import pytest

from drystone.diagrams.archify import ArchifyRefused
from drystone.logbook.citations import SnapshotCitation
from drystone.logbook.store import LogbookError, append, read_logbook
from drystone.mcp import diagram_tools
from drystone.phases.progress import record_resolution, summarize_phase
from drystone.project.restart import archive_name, perform
from drystone.project.store import load_project, save_language
from tests.mcp.test_diagram_tools import KEY, NAME, SUBNET, VPC
from tests.mcp.test_diagram_tools import capture_renderer as capture_renderer
from tests.mcp.test_diagram_tools import network as network
from tests.mcp.test_reading import NOW, call_tool, entry, save_full_snapshot


def _call(network, tool, **kwargs):
    project, directory, _, _ = network
    return call_tool(directory.parent, project.slug, tool, **kwargs)


def _create(network):
    return _call(network, "diagram_create", diagram_type="architecture", candidate=network[2])


def _diagrams(directory):
    return tuple(row.entry for row in read_logbook(directory).by_type("diagram_created"))


def _listed(diagram, status):
    path = f"diagrams/{diagram.file_name}"
    day = diagram.ts.date().isoformat()
    return f"- {path} | {diagram.subject} | {day} | #{diagram.seq} | {status}"


def test_create_appends_one_non_decision_entry_with_sources(network, capture_renderer):
    project, directory, candidate, evidence = network
    candidate["meta"]["title"] = f"Saved network: {NAME} {project.account_id}"
    append(directory, {"type": "phase_started", "phase_id": "phase-3"})
    record_resolution(directory, "phase-3", "3.1", "blocked", reason="Synthetic limitation")
    before = read_logbook(directory)
    assert not before.problems
    (row,) = before.by_type("snapshot_collected")
    snapshot = row.entry
    # The logbook records a canonical citation only once, regardless of input form.
    candidate["components"][0]["citations"] = [
        {"snapshot": snapshot.snapshot, "key": KEY, "region": evidence.region}
    ]
    assert _call(network, "diagram_list") == "No saved diagrams."
    result = _create(network)
    after = read_logbook(directory)
    assert not after.problems
    assert after.entries[:-1] == before.entries
    assert after.findings() == before.findings() == {}
    assert summarize_phase("phase-3", after, directory) == summarize_phase(
        "phase-3", before, directory
    )
    assert load_project(project.slug, base=directory.parent) == project
    (diagram,) = _diagrams(directory)
    assert diagram.diagram_type == "architecture"
    assert diagram.subject == capture_renderer[0]["meta"]["title"]
    assert NAME not in diagram.subject and project.account_id not in diagram.subject
    assert diagram.citations == (
        SnapshotCitation(snapshot=snapshot.snapshot, key=KEY, region=evidence.region),
    )
    assert len(diagram.evidence_fingerprint) == 64
    assert result == f"Diagram created: diagrams/{diagram.file_name}"

    history = _call(network, "logbook_read")
    assert f"#{diagram.seq} diagram_created" in history
    detail = _call(network, "logbook_read", seq=diagram.seq)
    assert f"diagrams/{diagram.file_name}" in detail
    assert diagram.evidence_fingerprint in detail
    assert f"/{KEY}@{evidence.region}]]" in detail
    assert _listed(diagram, "current") in _call(network, "diagram_list")


def test_only_changes_to_cited_evidence_make_a_diagram_stale(network, capture_renderer):
    project, directory, candidate, evidence = network
    assert _create(network).startswith("Diagram created:")
    (original,) = _diagrams(directory)
    for component in candidate["components"]:
        component.pop("citations")
        component["marking"] = "auditor_statement"
    candidate["connections"] = []
    candidate["boundaries"] = []
    candidate["meta"]["title"] = "Auditor sketch"
    assert _create(network).startswith("Diagram created:")
    _, sketch = _diagrams(directory)
    assert sketch.citations == ()
    assert sketch.file_name != original.file_name

    later = NOW + timedelta(days=1)
    unrelated = entry("ec2/vpcs", evidence.region, {"other": "Uncited evidence"})
    same_evidence = tuple(
        record.model_copy(update={"collected_at": later}) for record in (evidence, unrelated)
    )
    save_full_snapshot(directory, project, same_evidence, started_at=later)
    listed = _call(network, "diagram_list")
    assert "Saved diagrams (2):" in listed
    assert _listed(original, "current") in listed
    assert _listed(sketch, "current") in listed

    later += timedelta(days=1)
    changed = entry(KEY, evidence.region, {"Subnets": [{"VpcId": VPC, "SubnetId": SUBNET}]})
    changed = changed.model_copy(update={"collected_at": later})
    snapshot = save_full_snapshot(directory, project, (changed,), started_at=later)
    listed = _call(network, "diagram_list")
    assert _listed(original, "stale") in listed
    assert _listed(sketch, "current") in listed
    save_language(project.slug, "es", base=directory.parent)
    listed = _call(network, "diagram_list")
    assert "Diagramas guardados (2):" in listed
    assert _listed(original, "desactualizado") in listed
    assert _listed(sketch, "vigente") in listed
    save_language(project.slug, "en", base=directory.parent)

    candidate["meta"]["title"] = original.subject
    component = candidate["components"][0]
    component.pop("marking")
    component["citations"] = [f"[[evidence:{snapshot}/{KEY}@{evidence.region}]]"]
    assert _create(network).startswith("Diagram created:")
    _, _, redrawn = _diagrams(directory)
    listed = _call(network, "diagram_list")
    assert _listed(original, "stale") in listed
    assert _listed(redrawn, "current") in listed
    assert redrawn.evidence_fingerprint != original.evidence_fingerprint
    assert redrawn.file_name != original.file_name

    save_full_snapshot(directory, project, (), started_at=later + timedelta(days=1))
    assert _listed(redrawn, "stale") in _call(network, "diagram_list")


@pytest.mark.parametrize("failure", ["validation", "render", "publish", "logbook"])
def test_failed_create_does_not_leave_a_diagram_entry(
    network, capture_renderer, monkeypatch, failure
):
    _, directory, candidate, _ = network
    if failure == "validation":
        candidate["components"][0].pop("citations")
    elif failure == "render":

        def refuse(*args):
            raise ArchifyRefused("Synthetic refusal")

        monkeypatch.setattr(diagram_tools, "render_archify", refuse)
    elif failure == "publish":
        (directory / "diagrams").touch()
    else:

        def refuse(*args):
            raise LogbookError("Synthetic append failure")

        monkeypatch.setattr(diagram_tools, "append", refuse)
    before = read_logbook(directory).entries
    assert "Diagram created:" not in _create(network)
    assert read_logbook(directory).entries == before
    assert not list(directory.glob("diagrams/*.html"))
    assert _call(network, "diagram_list") == "No saved diagrams."


def test_restart_archives_diagrams_and_their_logbook_entries(network, capture_renderer):
    project, directory, _, _ = network
    assert _create(network).startswith("Diagram created:")
    (diagram,) = _diagrams(directory)
    path = directory / "diagrams" / diagram.file_name
    original = path.read_bytes()
    archived = perform(directory, slug=project.slug, base=directory.parent, name=archive_name(NOW))
    assert (archived / "diagrams" / diagram.file_name).read_bytes() == original
    assert _diagrams(archived) == (diagram,)
    assert not (directory / "diagrams").exists()
    assert not _diagrams(directory)
    assert _call(network, "diagram_list") == "No saved diagrams."
