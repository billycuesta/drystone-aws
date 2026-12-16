"""Returning to a phase still requires its readable full snapshot."""

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import close_phase
from drystone.project.store import create_project, load_project
from tests.mcp.test_reading import call_server_tool, save_full_snapshot
from tests.project.test_project_store import make_project


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("transition", ["resume", "reopen"])
def test_later_phase_transition_checks_snapshot_before_switching(tmp_path, language, transition):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)

    def call(name, **kwargs):
        return call_server_tool(server, name, **kwargs)

    assert "Phase started." in call("phase_start", phase_id=1)
    snapshot = save_full_snapshot(directory, project, ())
    manifest = directory / "snapshots" / snapshot / "manifest.json"
    original = manifest.read_bytes()
    assert "Phase started." in call("phase_start", phase_id=2)
    if transition == "reopen":
        close_phase(directory, "phase-2")
    assert ("Fase reanudada." if language == "es" else "Phase resumed.") in call(
        "phase_start", phase_id=1
    )
    before = read_logbook(directory).entries

    manifest.unlink()
    response = call("phase_start" if transition == "resume" else "phase_reopen", phase_id="phase-2")
    assert "phase 2 requires a readable full snapshot" in response
    assert "Confirm regions and capture the full snapshot (item 1.3)" in response
    assert "Confirme las regiones y capture el snapshot completo (punto 1.3)" in response
    assert load_project(project.slug, base=tmp_path).active_phase == "phase-1"
    assert read_logbook(directory).entries == before

    manifest.write_bytes(original)
    response = call("phase_start" if transition == "resume" else "phase_reopen", phase_id="phase-2")
    assert (
        ("Fase reanudada." if language == "es" else "Phase resumed.")
        if transition == "resume"
        else "phase-2 reopened"
    ) in response
    assert load_project(project.slug, base=tmp_path).active_phase == "phase-2"


def test_first_phase_can_resume_and_reopen_without_snapshot(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)
    assert "Phase started." in call_server_tool(server, "phase_start", phase_id=1)
    assert "Phase resumed." in call_server_tool(server, "phase_start", phase_id=1)
    close_phase(directory, "phase-1")
    assert "phase-1 reopened" in call_server_tool(server, "phase_reopen", phase_id="phase-1")
