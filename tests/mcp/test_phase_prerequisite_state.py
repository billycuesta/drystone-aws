from drystone.mcp.ui_state import build_ui_state
from drystone.project.store import create_project
from tests.mcp.test_reading import save_full_snapshot
from tests.project.test_project_store import make_project


def test_phase_prerequisite_reflects_readable_full_snapshot(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    assert [phase["prerequisite_met"] for phase in build_ui_state(directory)["phases"]] == [
        True,
        *([False] * 8),
    ]
    name = save_full_snapshot(directory, project, ())
    assert all(phase["prerequisite_met"] for phase in build_ui_state(directory)["phases"])
    (directory / "snapshots" / name / "manifest.json").unlink()
    assert [phase["prerequisite_met"] for phase in build_ui_state(directory)["phases"]] == [
        True,
        *([False] * 8),
    ]
