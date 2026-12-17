import asyncio
import json
from datetime import UTC, datetime, timedelta
from stat import S_IMODE

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.ai.config import AIConfig, config_path, save_config
from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import append, read_logbook
from drystone.mcp import ui_state
from drystone.mcp.findings import propose_finding
from drystone.mcp.scribe.archive import TURNS
from drystone.mcp.scribe.extract import STATE, extract_pending, last_annotated_summaries
from drystone.mcp.scribe.storage import append_row, open_store
from drystone.mcp.server import build_server
from drystone.phases import loader
from drystone.phases.loader import get_phase
from drystone.phases.progress import close_phase, record_finding, record_resolution, start_phase
from drystone.project.store import create_project, load_project
from tests.facts.test_tables import NOW, entry
from tests.mcp.test_confirm import authorize, call_text
from tests.mcp.test_reading import call_server_tool, call_tool, save_full_snapshot
from tests.mcp.test_scribe_extract import (
    _TURN,
    FakeBackend,
    _archive,
    _backend,
    _live_source,
    _trusted_context,
)
from tests.project.test_project_store import make_project

_SECRET = "AKIAIOSFODNN7EXAMPLE"


def _row(directory, store, **fields):
    with open_store(directory, store, write=True) as stream:
        append_row(stream, fields)


def _propose(directory, title):
    return propose_finding(
        directory,
        phase_id="phase-1",
        item_id="1.1",
        title=title,
        description="Not displayed",
        severity="medium",
    )


def test_build_empty_state_and_write_private_atomic_json(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    state = ui_state.build_ui_state(directory)

    updated_at = datetime.fromisoformat(state.pop("updated_at"))
    assert updated_at.tzinfo is UTC
    assert state == {
        "version": 1,
        "project": {
            "name": project.name,
            "account_id": project.account_id,
            "profile": "audit",
            "language": "en",
        },
        "snapshot": None,
        "phase": None,
        "phases": [
            {
                "id": f"phase-{number}",
                "number": number,
                "title": loader.get_phase_title(f"phase-{number}", "en"),
                "status": "not_started",
                "prerequisite_met": number == 1,
                "review_available": number == 1,
                "review_progress": {
                    "reviewed": 0,
                    "total": len(get_phase(f"phase-{number}").items),
                },
                "pending_proposals": 0,
                "resolved": 0,
                "total": sum(item.required for item in get_phase(f"phase-{number}").items),
                "later_evidence": False,
                "items": [
                    {
                        "id": item.id,
                        "title": loader.get_item_title(item.id, "en"),
                        "required": item.required,
                        "state": "pending",
                    }
                    for item in get_phase(f"phase-{number}").items
                ],
            }
            for number in range(1, 10)
        ],
        "phases_with_later_evidence": [],
        "proposed_findings": [],
        "accepted_findings": [],
        "discarded_findings": [],
        "findings_to_revalidate": [],
        "findings_to_revalidate_count": 0,
        "open_client_questions": [],
        "open_client_question_count": 0,
        "last_annotations": {"turn_id": "", "lines": [], "rejections": []},
        "pending_turn_count": 0,
    }
    path = directory / "mcp" / "ui_state.json"
    assert not path.exists()
    ui_state.write_ui_state(directory)
    initial_stat = path.stat()
    assert S_IMODE(initial_stat.st_mode) == 0o600
    assert set(path.parent.iterdir()) == {path}
    assert json.loads(path.read_text(encoding="utf-8"))["project"] == state["project"]

    ui_state.write_ui_state(directory)
    assert path.stat().st_ino != initial_stat.st_ino
    assert S_IMODE(path.stat().st_mode) == 0o600
    assert set(path.parent.iterdir()) == {path}


@pytest.mark.parametrize(
    ("language", "config_json", "expected"),
    [
        ("es", '{"language":"en"}', "es"),
        ("en", '{"language":"es"}', "en"),
        (None, '{"language":"es"}', "es"),
        (None, '{"language":"fr"}', "en"),
        (None, "{broken", "en"),
    ],
)
def test_ui_file_carries_resolved_language_without_rewriting_project(
    tmp_path, language, config_json, expected
):
    target = config_path()
    target.parent.mkdir(parents=True)
    target.write_text(config_json, encoding="utf-8")
    directory = create_project(make_project(language=language), base=tmp_path)
    metadata = directory / "project.json"
    before = metadata.read_bytes()

    ui_state.write_ui_state(directory)

    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["project"]["language"] == expected
    assert metadata.read_bytes() == before


@pytest.mark.parametrize("language", ["en", "es"])
def test_phase_navigation_projects_all_phases_without_changing_active_phase(tmp_path, language):
    project = make_project(active_phase="phase-1", active_item="1.1", language=language)
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    save_full_snapshot(directory, project, [])
    start_phase(directory, "phase-2")
    record_resolution(directory, "phase-2", "2.1", "blocked", reason="Synthetic limitation")
    state = ui_state.build_ui_state(directory)
    phases = state["phases"]
    assert len(phases) == 9
    assert [row["number"] for row in phases] == list(range(1, 10))
    assert [row["status"] for row in phases[:3]] == ["in_progress", "in_progress", "not_started"]
    assert phases[1]["resolved"] >= 1
    assert phases[1]["total"] >= phases[1]["resolved"]
    assert phases[1]["items"][0]["state"] == "blocked"
    assert phases[1]["items"][0]["required"] is True
    assert phases[1]["title"] == loader.get_phase_title("phase-2", language)
    assert phases[1]["items"][0]["title"] == loader.get_item_title("2.1", language)
    assert all(row["later_evidence"] is False for row in phases)
    assert state["phase"]["id"] == "phase-1"
    assert len(json.dumps(state).encode()) < 64 * 1024


def test_phase_navigation_stays_below_mod_limit_with_all_phases_started(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(directory, project, (entry("ec2/vpcs", "us-east-1", []),))
    for number in range(1, 10):
        start_phase(directory, f"phase-{number}")
    state = ui_state.build_ui_state(directory)
    assert len(state["phases"]) == 9
    assert all(phase["status"] == "in_progress" for phase in state["phases"])
    assert len(json.dumps(state).encode("utf-8")) < 64 * 1024


def test_phase_navigation_includes_closed_status(tmp_path):
    directory = create_project(make_project(active_phase="phase-1"), base=tmp_path)
    start_phase(directory, "phase-1")
    close_phase(directory, "phase-1")
    phases = ui_state.build_ui_state(directory)["phases"]
    assert phases[0]["status"] == "closed"
    assert phases[0]["later_evidence"] is False


@pytest.mark.parametrize("language", ["en", "es"])
def test_phase_navigation_marks_closed_phase_with_later_evidence(tmp_path, language):
    project = make_project(active_phase="phase-1", language=language)
    directory = create_project(project, base=tmp_path)
    initial = save_full_snapshot(
        directory, project, (entry("ec2/vpcs", "us-east-1", [{"id": "old"}]),)
    )
    start_phase(directory, "phase-1")
    record_resolution(
        directory,
        "phase-1",
        "1.1",
        basis="evidence",
        conclusion="Checked initial evidence.",
        citations=[{"snapshot": initial, "key": "ec2/vpcs", "region": "us-east-1"}],
    )
    close_phase(directory, "phase-1")
    save_full_snapshot(
        directory,
        project,
        (
            entry("ec2/vpcs", "us-east-1", [{"id": "new"}]).model_copy(
                update={"collected_at": NOW + timedelta(hours=1)}
            ),
        ),
        started_at=NOW + timedelta(hours=1),
    )

    phase = ui_state.build_ui_state(directory)["phases"][0]
    assert phase["status"] == "closed"
    assert phase["later_evidence"] is True
    assert phase["title"] == loader.get_phase_title("phase-1", language)
    assert phase["items"][0]["title"] == loader.get_item_title("1.1", language)
    assert phase["items"][0]["state"] == "revalidate"


def test_build_state_projects_engine_progress_snapshot_and_latest_completed_turn(tmp_path):
    project = make_project(active_phase="phase-1", active_item="1.5", profile=None)
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(
        directory,
        project,
        (
            entry("ec2/vpcs", "us-east-1", []),
            entry("ec2/subnets", "us-east-1", None, CollectionStatus.access_denied),
        ),
    )
    phase = get_phase("phase-1")
    start_phase(directory, phase.id)
    (directory / "inputs").mkdir()
    (directory / "inputs" / "scope.txt").write_text("Synthetic scope", encoding="utf-8")
    citations = [{"path": "inputs/scope.txt"}]
    record_resolution(
        directory, phase.id, "1.1", "reviewed", conclusion="Reviewed", citations=citations
    )
    record_resolution(directory, phase.id, "1.2", "blocked", reason="Waiting for scope")
    record_resolution(directory, phase.id, "1.3", "not_applicable", reason="Not in scope")
    record_resolution(
        directory, phase.id, "1.6", basis="auditor_declaration", conclusion="Client confirmed"
    )
    record_finding(
        directory,
        phase.id,
        "1.4",
        {
            "title": "Evidence gap",
            "description": "Confirm scope",
            "severity": "low",
            "citations": citations,
            "verification": "verified",
            "affected_resources": [],
            "rationale": "The scope list is incomplete",
            "reproduction_steps": [],
            "recommendation": "Confirm the scope list",
            "status": "open",
            "severity_change_condition": "",
        },
    )
    finding = _propose(directory, "Confirm access scope")
    for turn_id in ("turn-old", "turn-latest", "turn-still-pending"):
        _row(directory, TURNS, turn_id=turn_id)
    summary_lines = ["note: Confirmed", "item_addressed: 1.1"]
    _row(directory, STATE, turn_id="turn-latest", status="annotated", summaries=summary_lines)
    _row(directory, STATE, turn_id="turn-old", status="annotated", summaries=["note: Older"])

    state = ui_state.build_ui_state(directory)

    assert state["project"]["profile"] == ""
    assert state["snapshot"] == {
        "name": f"{project.account_id}-{NOW:%Y%m%dT%H%M%S%fZ}",
        "date": NOW.date().isoformat(),
        "gaps": 1,
    }
    states = {
        "1.1": "addressed",
        "1.2": "blocked",
        "1.3": "not_applicable",
        "1.4": "addressed",
        "1.5": "in_progress",
        "1.6": "addressed",
    }
    bases = {
        "1.1": "evidence",
        "1.2": "limitation",
        "1.3": "not_applicable",
        "1.4": "evidence",
        "1.6": "auditor_declaration",
    }
    assert state["phase"] == {
        "id": phase.id,
        "title": phase.title,
        "status": "in_progress",
        "later_evidence": False,
        "last_closure": None,
        "resolved": sum(item.required and item.id in bases for item in phase.items),
        "total": sum(item.required for item in phase.items),
        "items": [
            {
                "id": item.id,
                "title": item.title,
                "required": item.required,
                "state": states.get(item.id, "pending"),
                **({"basis": bases[item.id]} if item.id in bases else {}),
            }
            for item in phase.items
        ],
    }
    assert state["proposed_findings"] == [
        {"id": finding, "title": "Confirm access scope", "severity": "medium"}
    ]
    assert state["last_annotations"] == {
        "turn_id": "turn-latest",
        "lines": summary_lines,
        "rejections": [],
    }
    (directory / "inputs" / "scope.txt").unlink()
    assert ui_state.build_ui_state(directory)["phase"]["items"][0]["state"] == "revalidate"


def test_ui_state_projects_live_sources_of_current_item_and_finding(tmp_path):
    directory = create_project(make_project(active_phase="phase-1"), base=tmp_path)
    start_phase(directory, "phase-1")
    source = _live_source(directory, "123456789012", "success")
    review = record_resolution(
        directory, "phase-1", "1.2", basis="evidence", conclusion="Checked", citations=[source]
    )
    finding = propose_finding(
        directory,
        phase_id="phase-1",
        item_id="1.2",
        title="Observation",
        description="Details",
        severity="low",
        citations=[source],
    )
    token = f"[[file:{source['path']}]]"
    ui_state.write_ui_state(directory)
    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    item = next(item for item in state["phase"]["items"] if item["id"] == "1.2")
    assert item["state"] == "addressed" and item["live_citations"] == [token]
    assert state["proposed_findings"][0]["id"] == finding
    assert state["proposed_findings"][0]["live_citations"] == [token]
    assert "Synthetic result" not in json.dumps(state)

    _archive(directory, turn="undo-live-review", text="Undo the account treatment.")
    extract_pending(
        directory,
        _backend({"kind": "item_reopened", "target_id": review.id, "reason": "Undo treatment"}),
    )
    items = ui_state.build_ui_state(directory)["phase"]["items"]
    assert "live_citations" not in next(item for item in items if item["id"] == "1.2")


def test_ui_state_projects_current_finding_lifecycle(tmp_path):
    directory = create_project(make_project(active_phase="phase-1"), base=tmp_path)
    start_phase(directory, "phase-1")
    discarded = _propose(directory, "Duplicate")
    edited = _propose(directory, "Original")
    pending = _propose(directory, "New evidence")
    server = build_server(directory.name, base=tmp_path)

    async def yes(ctx, params):
        return authorize(params.message)

    assert (
        call_text(
            server,
            "finding_accept",
            {"finding_id": edited, "basis": "auditor_declaration", "statement": "I checked it"},
            callback=yes,
        )
        == f"{edited} accepted"
    )
    assert (
        call_text(server, "finding_edit", {"finding_id": edited, "title": "Revised"}, callback=yes)
        == f"{edited} edited"
    )
    append(
        directory,
        {
            "type": "finding_discarded",
            "finding_id": discarded,
            "reason": f"Duplicate {_SECRET}",
            "source_turn_id": "turn",
        },
    )
    for finding_id in (edited, pending):
        append(
            directory,
            {
                "type": "finding_to_revalidate",
                "finding_id": finding_id,
                "snapshot": "fixture-full",
                "changes": ["Evidence changed"],
            },
        )
    state = ui_state.build_ui_state(directory)
    assert [row["id"] for row in state["proposed_findings"]] == [pending]
    assert state["discarded_findings"][0]["id"] == discarded
    assert state["discarded_findings"][0]["reason"].startswith("Duplicate <secret:")
    assert _SECRET not in json.dumps(state)
    assert state["accepted_findings"] == [
        {
            "id": edited,
            "title": "Revised",
            "severity": "medium",
            "basis": "auditor_declaration",
            "edited": True,
        }
    ]
    assert state["findings_to_revalidate_count"] == 2
    assert [(row["id"], row["title"]) for row in state["findings_to_revalidate"]] == [
        (edited, "Revised"),
        (pending, "New evidence"),
    ]


def test_ui_state_keeps_legacy_refusals_out_of_saved_lines(tmp_path):
    directory = create_project(make_project(), base=tmp_path)
    _row(directory, TURNS, turn_id="legacy-turn")
    rejected_note = "no se pudo anotar: nota: la cita no es válida"
    rejected_finding = "no se pudo anotar: hallazgo propuesto: la cita no es válida"
    _row(
        directory,
        STATE,
        turn_id="legacy-turn",
        status="annotated",
        summaries=[rejected_note, "nota: Revisado"],
        finding_rejections=[rejected_finding],
    )
    assert ui_state.build_ui_state(directory)["last_annotations"] == {
        "turn_id": "legacy-turn",
        "lines": ["nota: Revisado"],
        "rejections": [rejected_note, rejected_finding],
    }
    assert last_annotated_summaries(directory) == ("nota: Revisado",)


def test_ui_state_moves_findings_to_accepted_and_keeps_rejections_separate(tmp_path):
    project = make_project(active_phase="phase-1")
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    accepted = _propose(directory, "Declared observation")
    pending = _propose(directory, "Another observation")
    server = build_server(project.slug, base=tmp_path)
    side_file = directory / "mcp" / "proposed_findings.jsonl"
    side_file.write_text("ignored legacy content")

    async def answer(ctx, params):
        return authorize(params.message)

    result = call_text(
        server,
        "finding_accept",
        {
            "finding_id": accepted,
            "basis": "auditor_declaration",
            "statement": "Auditor observed it",
        },
        callback=answer,
    )
    assert result == "H-1 accepted"
    _archive(directory)
    backend = _backend(
        {
            "kind": "proposed_finding",
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Uncited observation",
            "description": "Not verified",
            "severity": "medium",
        }
    )
    extract_pending(directory, backend)
    ((prompt, _, _),) = backend.calls
    context = _trusted_context(prompt)
    assert context["pending_proposed_findings"] == [{"id": pending, "title": "Another observation"}]
    assert context["accepted_findings"] == [
        {"id": accepted, "title": "Declared observation", "basis": "auditor_declaration"}
    ]

    state = json.loads((directory / "mcp" / "ui_state.json").read_text())
    assert state["proposed_findings"] == [
        {"id": pending, "title": "Another observation", "severity": "medium"}
    ]
    assert state["accepted_findings"] == [
        {
            "id": accepted,
            "title": "Declared observation",
            "severity": "medium",
            "basis": "auditor_declaration",
        }
    ]
    assert state["last_annotations"] == {
        "turn_id": _TURN,
        "lines": [],
        "rejections": [
            "Could not record proposed_finding: proposed finding requires a valid citation"
        ],
    }
    assert side_file.read_text() == "ignored legacy content"


def test_stop_refreshes_open_questions_for_the_mod_until_the_client_answers(tmp_path):
    directory = create_project(make_project(active_phase="phase-1"), base=tmp_path)
    path = directory / "mcp" / "ui_state.json"
    _archive(directory)
    extract_pending(
        directory,
        _backend(
            {
                "kind": "client_question",
                "phase_id": "phase-1",
                "item_id": "1.8",
                "question": "¿Quién mantiene el inventario?",
                "reason": "Identificar a la persona responsable",
            },
        ),
    )
    (request,) = read_logbook(directory).by_type("client_request")
    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["open_client_questions"] == [
        {"id": request.entry.id, "question": "¿Quién mantiene el inventario?", "unblocks": "1.8"}
    ]
    assert state["open_client_question_count"] == 1

    _archive(directory, turn="turn-client-answered")
    extract_pending(
        directory,
        _backend(
            {
                "kind": "client_answer",
                "question_id": request.entry.id,
                "answer": "Operaciones.",
                "source": "Reunión con el cliente",
            }
        ),
    )
    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["open_client_questions"] == []
    assert state["open_client_question_count"] == 0


def test_ui_state_preserves_last_closure_after_reopen_and_uses_latest_after_reclose(tmp_path):
    project = make_project(active_phase="phase-1", active_item="1.1")
    directory = create_project(project, base=tmp_path)
    phase_id = project.active_phase
    start_phase(directory, phase_id)
    first = close_phase(directory, phase_id)

    def projected_phase():
        path = directory / "mcp" / "ui_state.json"
        return json.loads(path.read_text())["phase"]

    ui_state.write_ui_state(directory)
    closed = projected_phase()
    assert closed["status"] == "closed"
    assert closed["last_closure"] == {"declared_limitations": list(first.declared_limitations)}
    assert closed["items"][0]["state"] == "pending"

    call_tool(tmp_path, project.slug, "phase_reopen", phase_id=phase_id)
    opened = projected_phase()
    assert opened["status"] == "in_progress"
    assert opened["last_closure"] == closed["last_closure"]
    assert opened["items"][0]["state"] == "pending"

    record_resolution(directory, phase_id, "1.1", basis="limitation", reason="No access")
    second = close_phase(directory, phase_id)
    ui_state.write_ui_state(directory)
    assert projected_phase()["status"] == "closed"
    assert projected_phase()["last_closure"] == {
        "declared_limitations": list(second.declared_limitations)
    }
    assert second.declared_limitations != first.declared_limitations


@pytest.mark.parametrize(
    ("project_language", "global_language", "expected"),
    [("es", "en", "es"), ("en", "es", "en"), (None, "es", "es")],
)
def test_written_ui_titles_follow_resolved_project_language(
    tmp_path, project_language, global_language, expected
):
    directory = create_project(
        make_project(active_phase="phase-1", language=project_language), base=tmp_path
    )
    save_config(AIConfig(language=global_language))
    catalogue = get_phase("phase-1")

    ui_state.write_ui_state(directory)

    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["project"]["language"] == expected
    phase = state["phase"]
    assert phase["title"] == ("Inventario" if expected == "es" else catalogue.title)
    expected_items = [item.title for item in catalogue.items]
    if expected == "es":
        expected_items = [
            "Identidad y acceso de auditoría",
            "Cuenta y organización",
            "Regiones",
            "Recursos por tipo y región",
            "Mapa de red",
            "Servicios de seguridad activos",
            "Cobertura de la captura",
            "Entornos y responsables",
            "Recursos que merecen atención",
        ]
    assert [item["title"] for item in phase["items"]] == expected_items
    assert "title_es" not in phase
    assert all("title_es" not in item for item in phase["items"])


@pytest.fixture
def install_catalog(tmp_path, monkeypatch):
    def install(phase, spanish=None):
        catalog = tmp_path / "catalog"
        catalog.mkdir()
        (catalog / f"{phase.id}.json").write_text(phase.model_dump_json(), encoding="utf-8")
        if spanish is not None:
            translations = catalog / "translations"
            translations.mkdir()
            (translations / "es.json").write_text(json.dumps(spanish), encoding="utf-8")
        monkeypatch.setattr(loader, "catalog_directory", lambda: catalog)
        loader._catalog.cache_clear()

    yield install
    loader._catalog.cache_clear()


def test_written_ui_titles_fall_back_for_missing_catalog_translations(tmp_path, install_catalog):
    catalogue = get_phase("phase-1")
    install_catalog(catalogue, {"phase-1": {"items": {"1.1": "Acceso para la auditoría"}}})
    save_config(AIConfig(language="es"))
    directory = create_project(make_project(active_phase="phase-1", language="es"), base=tmp_path)

    ui_state.write_ui_state(directory)

    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["project"]["language"] == "es"
    phase = state["phase"]
    assert phase["title"] == catalogue.title
    assert [item["title"] for item in phase["items"]] == [
        "Acceso para la auditoría",
        *(item.title for item in catalogue.items[1:]),
    ]
    assert "title_es" not in phase
    assert all("title_es" not in item for item in phase["items"])


@pytest.mark.parametrize("payload", ['{"language":"en"}', '{"language":"fr"}', "{broken"])
def test_non_spanish_or_invalid_config_keeps_english_titles(tmp_path, payload):
    target = config_path()
    target.parent.mkdir(parents=True)
    target.write_text(payload, encoding="utf-8")
    directory = create_project(make_project(active_phase="phase-1"), base=tmp_path)

    ui_state.write_ui_state(directory)

    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["project"]["language"] == "en"
    phase = state["phase"]
    assert phase["title"] == "Inventory"
    assert [item["title"] for item in phase["items"]] == [
        item.title for item in get_phase("phase-1").items
    ]
    assert "title_es" not in phase
    assert all("title_es" not in item for item in phase["items"])


def test_state_masks_before_truncating_and_limits_each_list(tmp_path, install_catalog):
    phase = get_phase("phase-1")
    long_text = "long title " * 10 + _SECRET + " tail"
    phase = phase.model_copy(
        update={
            "title": f"Catalog {_SECRET}",
            "items": tuple(
                phase.items[0].model_copy(update={"id": f"1.{index}", "title": long_text})
                for index in range(1, 33)
            ),
        }
    )
    install_catalog(phase)
    other_account = "210987654321"
    project = make_project(
        name=f"Project {_SECRET} {other_account}", profile=_SECRET, active_phase=phase.id
    )
    directory = create_project(project, base=tmp_path)
    for index in range(22):
        _propose(directory, f"{index}: {long_text}")
    _row(directory, TURNS, turn_id="turn-bounds")
    _row(
        directory,
        STATE,
        turn_id="turn-bounds",
        status="annotated",
        summaries=[f"note: {long_text}"] * 7,
    )

    state = ui_state.build_ui_state(directory)

    assert _SECRET[:8] not in json.dumps(state)
    assert other_account in state["project"]["name"]
    assert "<secret:" in state["project"]["profile"]
    assert state["project"]["account_id"] == project.account_id
    assert state["phase"]["total"] == 32
    assert state["phase"]["title"].startswith("Catalog <secret:")
    assert state["phase"]["items"][0]["title"] == "[redacted]"
    assert [item["id"] for item in state["phase"]["items"]] == [f"1.{i}" for i in range(1, 31)]
    assert [finding["id"] for finding in state["proposed_findings"]] == [
        f"H-{i}" for i in range(1, 21)
    ]
    assert len(state["last_annotations"]["lines"]) == 5

    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, (dict, list)):
            for child in value.values() if isinstance(value, dict) else value:
                yield from strings(child)

    assert max(map(len, strings(state))) == 120


def test_write_refuses_an_mcp_directory_symlink(tmp_path):
    directory = create_project(make_project(), base=tmp_path)
    target = tmp_path / "elsewhere"
    target.mkdir()
    (directory / "mcp").symlink_to(target, target_is_directory=True)

    with pytest.raises(OSError):
        ui_state.write_ui_state(directory)
    assert not list(target.iterdir())


def test_failed_build_names_the_active_phase_and_marks_partial(tmp_path, monkeypatch):
    project = make_project(active_phase="phase-1")
    directory = create_project(project, base=tmp_path)
    path = directory / "mcp" / "ui_state.json"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "phase": {"id": "phase-7"}}), encoding="utf-8")

    def broken_summary(*args, **kwargs):
        raise RuntimeError("simulated summary failure")

    monkeypatch.setattr(ui_state, "summarize_phase", broken_summary)
    ui_state.refresh_ui_state(directory)

    state = json.loads(path.read_text(encoding="utf-8"))
    active = load_project(project.slug, base=tmp_path).active_phase
    assert state["phase"]["id"] == active == "phase-1"
    assert state["phase"]["title"] == loader.get_phase_title("phase-1", "en")
    assert state["state_partial"] is True
    assert "phase-7" not in path.read_text(encoding="utf-8")


def test_failed_build_without_a_readable_project_removes_the_stale_state(tmp_path, monkeypatch):
    project = make_project(active_phase="phase-1")
    directory = create_project(project, base=tmp_path)
    path = directory / "mcp" / "ui_state.json"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "phase": {"id": "phase-7"}}), encoding="utf-8")

    def unreadable(*args, **kwargs):
        raise RuntimeError("simulated project failure")

    monkeypatch.setattr(ui_state, "build_ui_state", unreadable)
    monkeypatch.setattr(ui_state, "load_project", unreadable)
    ui_state.refresh_ui_state(directory)

    assert not path.exists()


def test_successful_phase_tools_refresh_the_file(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    path = directory / "mcp" / "ui_state.json"

    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["phase"]["id"] == "phase-1"
    assert state["phase"]["items"][0]["state"] == "pending"

    record_resolution(directory, "phase-1", "1.1", "blocked", reason="Waiting for scope")
    assert "1.1" in call_tool(tmp_path, project.slug, "phase_status")
    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["phase"]["items"][0]["state"] == "blocked"


def test_state_phase_matches_the_project_active_phase_after_phase_start(tmp_path):
    project = make_project()
    directory = create_project(project, base=tmp_path)

    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    active = load_project(project.slug, base=tmp_path).active_phase
    assert state["phase"]["id"] == active == "phase-1"


@pytest.mark.parametrize(
    ("language", "global_language", "title"),
    [("es", "en", "IAM y gestión de usuarios"), ("en", "es", "IAM and user management")],
)
def test_phase_four_start_publishes_titles_in_project_language(
    tmp_path, language, global_language, title
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_config(AIConfig(language=global_language))
    save_full_snapshot(directory, project, ())

    assert "Phase started." in call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-4")

    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["project"]["language"] == language
    items = [
        {
            "id": f"4.{number}",
            "title": loader.get_item_title(f"4.{number}", language),
            "required": number <= 8,
            "state": "pending",
        }
        for number in range(1, 11)
    ]
    assert state["phase"] == {
        "id": "phase-4",
        "title": title,
        "status": "in_progress",
        "later_evidence": False,
        "last_closure": None,
        "resolved": 0,
        "total": 8,
        "items": items,
    }


@pytest.mark.parametrize(
    (
        "language",
        "global_language",
        "title",
        "administrative",
        "assignment",
        "broad",
        "privilege_change",
        "trust",
        "external_trust",
        "workload_roles",
        "limits",
        "security_controls",
    ),
    [
        (
            "es",
            "en",
            "Permisos",
            "Permisos administrativos",
            "Asignación de políticas",
            "Permisos amplios",
            "Escalada de privilegios",
            "Confianza de rol",
            "Confianza entre cuentas y con terceros",
            "Roles de cómputo y servicios",
            "Límites de permisos",
            "Permisos sobre controles de seguridad",
        ),
        (
            "en",
            "es",
            "Permissions",
            "Administrative permissions",
            "Policy assignment",
            "Broad permissions",
            "Privilege escalation",
            "Role trust",
            "Cross-account and third-party trust",
            "Compute and service roles",
            "Permissions limits",
            "Security control permissions",
        ),
    ],
)
def test_phase_five_start_publishes_nine_pending_points(
    tmp_path,
    language,
    global_language,
    title,
    administrative,
    assignment,
    broad,
    privilege_change,
    trust,
    external_trust,
    workload_roles,
    limits,
    security_controls,
):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    save_config(AIConfig(language=global_language))
    save_full_snapshot(directory, project, ())

    started = call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-5")
    assert "5.1 | Administrative permissions | required | pending" in started
    assert "5.2 | Policy assignment | required | pending" in started
    assert "5.3 | Broad permissions | required | pending" in started
    assert "5.4 | Privilege escalation | required | pending" in started
    assert "5.5 | Role trust | required | pending" in started
    assert "5.6 | Cross-account and third-party trust | required | pending" in started
    assert "5.7 | Compute and service roles | required | pending" in started
    assert "5.8 | Permissions limits | required | pending" in started
    assert "5.9 | Security control permissions | required | pending" in started
    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["project"]["language"] == language
    assert state["phase"] == {
        "id": "phase-5",
        "title": title,
        "status": "in_progress",
        "later_evidence": False,
        "last_closure": None,
        "resolved": 0,
        "total": 10,
        "items": [
            {"id": "5.1", "title": administrative, "required": True, "state": "pending"},
            {"id": "5.2", "title": assignment, "required": True, "state": "pending"},
            {"id": "5.3", "title": broad, "required": True, "state": "pending"},
            {"id": "5.4", "title": privilege_change, "required": True, "state": "pending"},
            {"id": "5.5", "title": trust, "required": True, "state": "pending"},
            {"id": "5.6", "title": external_trust, "required": True, "state": "pending"},
            {"id": "5.7", "title": workload_roles, "required": True, "state": "pending"},
            {"id": "5.8", "title": limits, "required": True, "state": "pending"},
            {"id": "5.9", "title": security_controls, "required": True, "state": "pending"},
            {
                "id": "5.10",
                "title": "Acceso a datos y secretos"
                if language == "es"
                else "Data and secret access",
                "required": True,
                "state": "pending",
            },
        ],
    }


def test_middleware_only_refreshes_successful_tool_calls(tmp_path, monkeypatch):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    server = build_server(project.slug, base=tmp_path)
    writes = []
    monkeypatch.setattr(ui_state, "write_ui_state", writes.append)

    @server.tool(structured_output=False)
    def fail() -> str:
        raise ValueError("failed intentionally")

    async def exercise():
        async with Client(InMemoryTransport(server)) as client:
            await client.list_tools()
            assert (await client.call_tool("fail", {})).is_error
            assert writes == [directory]
            assert not (await client.call_tool("project_status", {})).is_error

    asyncio.run(exercise())
    assert writes == [directory, directory]


@pytest.mark.parametrize("write_fails", [False, True])
def test_extractor_refreshes_after_committing_annotations(tmp_path, monkeypatch, write_fails):
    directory = create_project(make_project(), base=tmp_path)
    _archive(directory)
    path = directory / "mcp" / "ui_state.json"
    attempts = []
    expected = ("note: Reviewed the scope",)
    write = ui_state.write_ui_state

    def observe(project_dir):
        attempts.append(last_annotated_summaries(project_dir))
        if write_fails:
            raise OSError("simulated UI write error")
        write(project_dir)

    monkeypatch.setattr(ui_state, "write_ui_state", observe)
    extract_pending(directory, _backend({"kind": "note", "text": "Reviewed the scope"}))

    assert attempts == [expected]
    assert last_annotated_summaries(directory) == expected
    rows = (directory / "mcp" / STATE).read_text(encoding="utf-8").splitlines()
    assert json.loads(rows[-1])["status"] == "annotated"
    if write_fails:
        # The failed full build still leaves the active phase, marked partial.
        assert json.loads(path.read_text(encoding="utf-8"))["state_partial"] is True
    else:
        assert json.loads(path.read_text(encoding="utf-8"))["last_annotations"] == {
            "turn_id": _TURN,
            "lines": list(expected),
            "rejections": [],
        }


def test_pending_turn_is_published_after_two_failures_and_cleared_after_retry(tmp_path):
    directory = create_project(make_project(), base=tmp_path)
    _archive(directory, turn="earlier-turn", text="Earlier successful turn")
    extract_pending(directory, _backend({"kind": "note", "text": "Earlier note"}))
    path = directory / "mcp" / "ui_state.json"

    def state():
        return json.loads(path.read_text(encoding="utf-8"))

    earlier_notice = state()["last_annotations"]
    failed = FakeBackend("Truncated extractor reply")
    _archive(directory, text="Try to record this turn", runner=lambda p: extract_pending(p, failed))
    assert len(failed.calls) == 2
    assert state()["pending_turn_count"] == 1
    assert state()["last_annotations"] == earlier_notice

    def reply(prompt):
        if "Follow-up turn" in prompt:
            return '{"annotations": []}'
        return "Truncated again"

    _archive(
        directory,
        turn="follow-up",
        text="Follow-up turn",
        runner=lambda p: extract_pending(p, FakeBackend(reply)),
    )
    assert state()["pending_turn_count"] == 1  # Repeated failure, even with a newer completed turn.
    assert state()["last_annotations"]["turn_id"] == "follow-up"

    extract_pending(directory, _backend({"kind": "note", "text": "Recovered note"}))
    assert state()["pending_turn_count"] == 0
    recovered = [
        row.entry for row in read_logbook(directory).by_type("note") if row.entry.turn_id == _TURN
    ]
    assert [entry.text for entry in recovered] == ["Recovered note"]


def test_ui_refresh_error_does_not_prevent_startup_or_change_the_tool_result(tmp_path, monkeypatch):
    project = make_project()
    directory = create_project(project, base=tmp_path)
    attempts = []

    def fail(project_dir):
        attempts.append(project_dir)
        raise RuntimeError("presentation unavailable")

    monkeypatch.setattr(ui_state, "write_ui_state", fail)
    server = build_server(project.slug, base=tmp_path)
    assert attempts == [directory]

    result = call_server_tool(server, "project_status")

    assert attempts == [directory, directory]
    assert f"Project: {project.name}" in result
