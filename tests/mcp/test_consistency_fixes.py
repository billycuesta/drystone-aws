import io
import json
from pathlib import Path

import pytest
from mcp.types import ElicitResult

from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.archive import stop
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.phases.progress import record_resolution, start_phase
from drystone.project.store import create_project
from tests.mcp.test_capture_regions import awaiting as awaiting
from tests.mcp.test_capture_regions import capture_project as capture_project
from tests.mcp.test_capture_regions import fake_inventory as fake_inventory
from tests.mcp.test_confirm import CONFIRMATION_PROTOCOLS, call_text
from tests.project.test_project_store import make_project


@pytest.mark.parametrize("outcome", ["confirmed", "declined", "unmatched", "earlier-turn"])
def test_scribe_does_not_duplicate_a_region_decision_already_recorded_in_this_turn(
    awaiting, outcome
):
    server, _, _, directory = awaiting

    async def respond(ctx, params):
        if outcome == "declined":
            return ElicitResult(action="decline")
        return ElicitResult(action="accept", content={"regions": "us-east-1, us-west-2"})

    result = call_text(server, "snapshot_regions_confirm", callback=respond)
    before = read_logbook(directory).by_type("scope_decision")
    if outcome == "declined":
        assert before == ()
    else:
        (official,) = before
        assert official.entry.origin == "auditor"
        assert official.entry.confirmed_by_auditor
        assert "Confirmed regions: us-east-1, us-west-2." in official.entry.text

    independent_decision = "Excluimos las cuentas de prueba."
    auditor_message = f"Confirma las regiones. {independent_decision}"
    rows = [
        {
            "type": "user",
            "uuid": "scope-turn",
            "message": {"role": "user", "content": auditor_message},
        },
        {
            "type": "assistant",
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "name": "mcp__drystone__snapshot_regions_confirm",
                        "id": "call-confirm",
                    }
                ],
            },
        },
        {
            "type": "user",
            "message": {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "another-call" if outcome == "unmatched" else "call-confirm",
                        "content": [{"type": "text", "text": result}],
                    }
                ],
            },
        },
    ]
    if outcome == "earlier-turn":
        rows.append(
            {
                "type": "user",
                "uuid": "next-turn",
                "message": {"role": "user", "content": independent_decision},
            }
        )
    transcript = directory / "scope-transcript.jsonl"
    transcript.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    payload = {
        "hook_event_name": "Stop",
        "session_id": "test-session",
        "transcript_path": str(transcript),
    }

    annotations = [{"kind": "scope_decision", "text": independent_decision, "explicit": True}]
    if outcome == "confirmed":
        annotations[0]["auditor_quote"] = independent_decision
        annotations.append(
            {
                "kind": "scope_decision",
                "text": "Quedaron aprobadas ambas regiones.",
                "explicit": True,
            }
        )

    class Backend:
        def complete(self, prompt, *, system, timeout):
            return json.dumps({"annotations": annotations})

    stop(directory, io.StringIO(json.dumps(payload)), runner=lambda _: None)
    extract_pending(directory, Backend())

    *originals, separate = read_logbook(directory).by_type("scope_decision")
    assert tuple(originals) == before
    assert separate.entry.text == independent_decision
    assert separate.entry.origin == "agent_proposed"


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("optional_pending", [True, False])
def test_close_success_reports_the_path_and_decision(tmp_path, protocol, optional_pending):
    project = make_project(active_phase="phase-1")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    for item in get_phase("phase-1").items:
        if item.required or not optional_pending:
            record_resolution(
                directory, "phase-1", item.id, "not_applicable", reason="Out of scope"
            )
    server = build_server(project.slug, base=tmp_path)
    dialogs = []

    async def confirm(ctx, params):
        dialogs.append(params.message)
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    result = call_text(server, "phase_close", callback=confirm, protocol=protocol)

    assert len(dialogs) == int(optional_pending)
    assert "phase-1 closed" in result
    assert (
        "Confirmation dialog shown; the auditor chose to close."
        if optional_pending
        else "No confirmation dialog was shown; Drystone closed the phase directly."
    ) in result


def test_conduct_requires_faithful_closure_fact_and_decision_reporting():
    path = Path(__file__).resolve().parents[2] / "plugins/drystone-audit/conduct.md"
    conduct = " ".join(path.read_text(encoding="utf-8").split())
    assert "Report a successful closure exactly as Drystone's result states" in conduct
    assert "whether the confirmation dialog ran and what was decided" in conduct
    assert "restate it as verified and repeat its supporting citation" in conduct
    assert "Build decision summaries only from logbook entries and auditor messages" in conduct
    assert "Never include an assistant offer as an auditor request or decision" in conduct
