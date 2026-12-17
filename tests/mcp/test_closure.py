import json
from datetime import UTC, datetime

import pytest
from mcp.types import ElicitResult

from drystone.ai.config import AIConfig, save_config
from drystone.logbook.store import read_logbook
from drystone.mcp import ui_state
from drystone.mcp.findings import propose_finding
from drystone.mcp.server import build_server
from drystone.phases import loader
from drystone.phases.loader import get_phase
from drystone.phases.progress import record_resolution, start_phase, summarize_phase
from drystone.project.store import create_project, load_project
from tests.mcp.test_confirm import (
    CONFIRMATION_PROTOCOLS,
    authorize,
    call_text,
)
from tests.project.test_project_store import make_project

DECLINED_ES = "Rechazado por el auditor: no se ejecutó ni aplicó nada."
CANCELLED_ES = "Cancelado por el auditor: no se ejecutó ni aplicó nada."
REQUIRED_ES = "requiere confirmación del auditor"
KEPT_OPEN_ES = "Fase mantenida abierta: el auditor decidió no cerrarla; no se cerró nada."


@pytest.fixture
def audit(request, tmp_path):
    project = make_project(active_phase="phase-1", language=getattr(request, "param", "es"))
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    open_items = summarize_phase("phase-1", read_logbook(directory), directory).required_open
    assert len(open_items) > 1
    return directory, build_server(project.slug, base=tmp_path), open_items


def request(
    server,
    *,
    callback=None,
    phase_id=None,
    protocol="2025-11-25",
):
    arguments = {}
    if phase_id is not None:
        arguments["phase_id"] = phase_id
    return call_text(server, "phase_close", arguments, callback=callback, protocol=protocol)


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_close_with_complete_coverage_needs_no_elicitation(audit, protocol):
    directory, server, _ = audit
    for item in get_phase("phase-1").items:
        record_resolution(directory, "phase-1", item.id, "not_applicable", reason="Outside scope")

    before = read_logbook(directory).entries

    async def unexpected_question(ctx, params):
        pytest.fail(f"Complete phase prompted: {params.message}")

    result = request(server, callback=unexpected_question, protocol=protocol)

    assert "phase-1 closed" in result
    *prior, closed = read_logbook(directory).entries
    assert tuple(prior) == before
    assert closed.type == "phase_closed"
    assert closed.phase_id == "phase-1"
    assert (
        closed.declared_limitations == closed.untreated_optional == closed.undecided_proposals == ()
    )
    assert "verdict" not in closed.model_dump()


def test_close_treats_explicit_limitations_as_already_covered(audit):
    directory, server, _ = audit
    for item in get_phase("phase-1").items:
        record_resolution(directory, "phase-1", item.id, basis="limitation", reason="No access")
    before = read_logbook(directory).entries

    assert "phase-1 closed" in request(server, phase_id="phase-1")
    *prior, closed = read_logbook(directory).entries
    assert tuple(prior) == before
    assert closed.declared_limitations == ()
    assert closed.untreated_optional == ()


def test_close_without_elicitation_never_writes_when_items_are_open(audit):
    directory, server, _ = audit
    before = read_logbook(directory)

    result = request(server)

    assert result == "requires auditor confirmation"
    assert read_logbook(directory) == before


@pytest.fixture
def spanish_catalog(request, tmp_path, monkeypatch):
    phase = get_phase("phase-1")
    catalog = tmp_path / "catalog"
    translations = catalog / "translations"
    translations.mkdir(parents=True)
    (catalog / "phase-1.json").write_text(phase.model_dump_json(), encoding="utf-8")
    spanish = {"items": {"1.1": "Acceso de auditoría"}}
    if request.param is not None:
        spanish["title"] = request.param
    (translations / "es.json").write_text(json.dumps({phase.id: spanish}), encoding="utf-8")
    monkeypatch.setattr(loader, "catalog_directory", lambda: catalog)
    loader._catalog.cache_clear()
    yield
    loader._catalog.cache_clear()


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("decision", ["Cerrar", "No cerrar"])
@pytest.mark.parametrize(
    ("audit", "global_language", "spanish_catalog", "expected_title"),
    [
        pytest.param("en", "es", "Inventario general", "Inventory", id="english"),
        pytest.param("es", "en", "Inventario general", "Inventario general", id="spanish"),
        pytest.param("es", "en", None, "Inventory", id="missing-spanish-title"),
        pytest.param(None, "es", "Inventario general", "Inventario general", id="global-spanish"),
    ],
    indirect=["audit", "spanish_catalog"],
)
def test_close_localizes_title_and_choices_without_changing_values(
    audit, protocol, decision, global_language, spanish_catalog, expected_title
):
    directory, server, _ = audit
    phase = get_phase("phase-1")
    save_config(AIConfig(language=global_language))
    language = load_project(directory.name, base=directory.parent).language or global_language
    ui_state.write_ui_state(directory)
    state = json.loads((directory / "mcp" / "ui_state.json").read_text(encoding="utf-8"))
    assert state["project"]["language"] == language
    title = state["phase"]["title"]
    assert title == expected_title
    messages = []
    schemas = []
    before = read_logbook(directory)

    async def answer(ctx, params):
        messages.append(params.message)
        schemas.append(params.requested_schema["properties"]["decision"])
        return ElicitResult(action="accept", content={"decision": decision})

    result = request(server, callback=answer, protocol=protocol)
    if decision == "Cerrar":
        assert "phase-1 closed" in result
        assert "Confirmation dialog shown; the auditor chose to close." in result
    else:
        assert result == (
            "Phase kept open: the auditor chose not to close it; nothing was closed."
            if language == "en"
            else "Fase mantenida abierta: el auditor decidió no cerrarla; no se cerró nada."
        )
    (message,) = messages
    (choices,) = schemas
    first, counts, required, *_, reference = message.splitlines()
    if language == "en":
        assert first == f"Close Phase {phase.number} · {title}?"
        assert counts.startswith("Pending: ")
        assert required.startswith("Untreated required items (declared limitations): ")
        assert reference.startswith("Progress reference: ")
        assert choices["oneOf"] == [
            {"const": "Cerrar", "title": "Close"},
            {"const": "No cerrar", "title": "Do not close"},
        ]
    else:
        assert first == f"¿Cerrar Fase {phase.number} · {title}?"
        assert counts.startswith("Pendientes: ")
        assert reference.startswith("Referencia de progreso: ")
        assert choices["enum"] == ["Cerrar", "No cerrar"]
    if decision == "No cerrar":
        assert read_logbook(directory) == before


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_close_records_all_three_gap_categories_without_treating_items(audit, protocol):
    directory, server, open_items = audit
    optional = tuple(item.id for item in get_phase("phase-1").items if not item.required)
    proposed = propose_finding(
        directory,
        phase_id="phase-1",
        item_id=open_items[0],
        title="Proposal",
        description="Candidate",
        severity="low",
    )
    second_proposal = propose_finding(
        directory,
        phase_id="phase-1",
        item_id=open_items[0],
        title="Second proposal",
        description="Another candidate",
        severity="medium",
    )
    other_phase = propose_finding(
        directory,
        phase_id="phase-2",
        item_id="2.1",
        title="Other phase",
        description="Candidate",
        severity="low",
    )
    before = read_logbook(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        assert read_logbook(directory) == before
        schema = params.requested_schema
        assert list(schema["properties"]) == schema["required"] == ["decision"]
        assert schema["properties"]["decision"]["enum"] == ["Cerrar", "No cerrar"]
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    result = request(server, callback=answer, phase_id="phase-1", protocol=protocol)

    assert "phase-1 closed" in result
    (message,) = messages
    lines = message.splitlines()
    assert lines[:3] == [
        "¿Cerrar Fase 1 · Inventario?",
        f"Pendientes: {len(open_items)} obligatorios, {len(optional)} opcionales, "
        "2 propuestas sin decidir.",
        f"Propuestas de hallazgo sin decidir: {proposed}, {second_proposal}",
    ]
    required_line, optional_line, reference = lines[3:]
    assert (
        required_line
        == f"Obligatorios sin tratar (limitaciones declaradas): {', '.join(open_items)}"
    )
    assert optional_line == f"Opcionales sin tratar: {', '.join(optional)}"
    assert other_phase not in message
    assert reference.startswith("Referencia de progreso: ")
    assert "drystone-untrusted" not in message
    (closed,) = read_logbook(directory).entries[len(before.entries) :]
    assert closed.type == "phase_closed"
    assert closed.phase_id == "phase-1"
    assert closed.declared_limitations == open_items
    assert closed.untreated_optional == optional
    assert closed.undecided_proposals == (proposed, second_proposal)


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    "action", ["decline", "cancel", "unsupported", "empty", "invalid", "missing", "no"]
)
def test_close_with_limitations_fails_closed(audit, action, protocol):
    directory, server, _ = audit
    before = read_logbook(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        if action == "missing":
            return authorize(params.message)
        if action in {"empty", "invalid", "no"}:
            choice = {"empty": "", "invalid": "Close", "no": "No cerrar"}[action]
            return ElicitResult(action="accept", content={"decision": choice})
        return ElicitResult(action=action)

    result = request(
        server,
        callback=None if action == "unsupported" else answer,
        protocol=protocol,
    )

    expected = {
        "decline": DECLINED_ES,
        "cancel": CANCELLED_ES,
        "no": KEPT_OPEN_ES,
    }
    assert result == expected.get(action, "requires auditor confirmation")
    assert len(messages) == (0 if action == "unsupported" else 1)
    assert read_logbook(directory) == before


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("remaining", ["optional", "proposal"])
def test_optional_or_proposal_alone_still_needs_confirmation(audit, protocol, remaining):
    directory, server, _ = audit
    phase = get_phase("phase-1")
    for item in phase.items:
        if item.required or remaining == "proposal":
            record_resolution(directory, phase.id, item.id, "not_applicable", reason="Out of scope")
    if remaining == "proposal":
        propose_finding(
            directory,
            phase_id=phase.id,
            item_id=phase.items[0].id,
            title="Proposal",
            description="Candidate",
            severity="low",
        )
    before = read_logbook(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="decline")

    assert request(server, callback=answer, protocol=protocol) == DECLINED_ES
    (message,) = messages
    assert ("Opcionales sin tratar" in message) == (remaining == "optional")
    assert ("Propuestas de hallazgo sin decidir" in message) == (remaining == "proposal")
    assert "Obligatorios sin tratar" not in message
    assert read_logbook(directory) == before


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("accepted", [False, True], ids=["undecided", "accepted"])
def test_only_undecided_logbook_findings_count_as_missing(audit, protocol, accepted):
    directory, server, _ = audit
    phase = get_phase("phase-1")
    for item in phase.items:
        record_resolution(directory, phase.id, item.id, "not_applicable", reason="Outside scope")
    (directory / "inputs").mkdir()
    (directory / "inputs" / "observation.txt").write_text("Synthetic audit evidence")
    finding_id = propose_finding(
        directory,
        phase_id=phase.id,
        item_id=phase.items[0].id,
        title="Observation",
        description="Candidate",
        severity="low",
        citations=({"path": "inputs/observation.txt"},),
    )

    if accepted:

        async def confirm_finding(ctx, params):
            return authorize(params.message)

        result = call_text(
            server,
            "finding_accept",
            {"finding_id": finding_id},
            callback=confirm_finding,
            protocol=protocol,
        )
        assert result == f"{finding_id} accepted"

    before = read_logbook(directory)
    proposal = next(entry for entry in before.entries if entry.type == "proposed_finding")
    messages = []

    async def confirm_close(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    result = request(server, callback=confirm_close, protocol=protocol)
    assert f"{phase.id} closed" in result
    if accepted:
        assert "No confirmation dialog was shown; Drystone closed the phase directly." in result
    else:
        assert "Confirmation dialog shown; the auditor chose to close." in result
    *prior, closed = read_logbook(directory).entries
    assert tuple(prior) == before.entries
    assert closed.type == "phase_closed"
    assert closed.declared_limitations == closed.untreated_optional == ()
    if accepted:
        assert messages == []
        assert closed.undecided_proposals == ()
    else:
        (message,) = messages
        assert message.splitlines()[1:3] == [
            "Pendientes: 0 obligatorios, 0 opcionales, 1 propuesta sin decidir.",
            f"Propuestas de hallazgo sin decidir: {finding_id}",
        ]
        assert proposal.id not in message
        assert closed.undecided_proposals == (finding_id,)


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("complete", [False, True])
def test_stale_confirmation_does_not_block_items(audit, protocol, complete):
    directory, server, open_items = audit
    before = read_logbook(directory)
    changed = open_items if complete else open_items[:1]
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        # Coverage changes independently while the auditor is considering the request.
        for item_id in changed:
            record_resolution(
                directory, "phase-1", item_id, "not_applicable", reason="Outside scope"
            )
        if complete:
            for item in get_phase("phase-1").items:
                if not item.required:
                    record_resolution(
                        directory, "phase-1", item.id, "not_applicable", reason="Outside scope"
                    )
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    result = request(server, callback=answer, protocol=protocol)

    assert "changed" in result
    assert len(messages) == 1
    independent_updates = read_logbook(directory).entries[len(before.entries) :]
    optional = tuple(item.id for item in get_phase("phase-1").items if not item.required)
    assert tuple(update.item_id for update in independent_updates) == (
        changed + (optional if complete else ())
    )
    assert all(update.resolution == "not_applicable" for update in independent_updates)


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("audit", "reason"),
    [("en", "At the auditor's request"), ("es", "A petición del auditor")],
    indirect=["audit"],
)
def test_reopen_without_dialog_and_reclose_keeps_history(audit, protocol, reason):
    directory, server, open_items = audit
    args = {"phase_id": "phase-1"}

    async def confirm_close(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    async def unexpected_question(ctx, params):
        pytest.fail(f"Reopen prompted: {params.message}")

    def tool(name):
        return call_text(server, name, args, protocol=protocol, callback=unexpected_question)

    before = read_logbook(directory).entries
    assert "not closed" in tool("phase_reopen")
    assert read_logbook(directory).entries == before

    assert "phase-1 closed" in request(server, callback=confirm_close, protocol=protocol)
    *_, first_close = read_logbook(directory).entries
    assert "already started or closed" in tool("phase_start")
    assert read_logbook(directory).entries == (*before, first_close)
    assert tool("phase_reopen") == "phase-1 reopened"
    phase_status = tool("phase_status")
    assert "Status: in_progress" in phase_status
    assert f"Last closure — declared limitations: {', '.join(open_items)}" in phase_status
    project_status = call_text(server, "project_status", protocol=protocol)
    assert "Active phase status: in_progress" in project_status
    assert f"Last closure — declared limitations: {', '.join(open_items)}" in project_status
    *_, reopened = read_logbook(directory).entries
    assert reopened.type == "phase_reopened"
    assert reopened.phase_id == "phase-1"
    assert reopened.reason == reason
    assert reason in tool("logbook_read")
    assert "not closed" in tool("phase_reopen")

    record_resolution(directory, "phase-1", open_items[0], basis="limitation", reason="No access")
    assert "phase-1 closed" in request(server, callback=confirm_close, protocol=protocol)
    *history, review, second_close = read_logbook(directory).entries
    assert tuple(history) == (*before, first_close, reopened)
    assert review.type == "item_reviewed"
    assert first_close.declared_limitations == open_items
    assert second_close.declared_limitations == open_items[1:]
    phase_status = tool("phase_status")
    assert "Status: closed" in phase_status
    last_limitations = f"Last closure — declared limitations: {', '.join(open_items[1:])}"
    assert last_limitations in phase_status
    project_status = call_text(server, "project_status", protocol=protocol)
    assert "Active phase status: closed" in project_status
    assert last_limitations in project_status


def test_logbook_reads_legacy_closure_without_displaying_its_verdict(audit):
    directory, server, _ = audit
    path = directory / "logbook.jsonl"
    legacy = {
        "type": "phase_closed",
        "phase_id": "phase-1",
        "seq": read_logbook(directory).entries[-1].seq + 1,
        "id": "a" * 32,
        "ts": datetime.now(UTC).isoformat(),
        "verdict": "not_reached",
        "reason": "Registro legado de cierre",
    }
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(legacy) + "\n")
    output = call_text(server, "logbook_read")
    assert "phase_closed" in output
    assert legacy["reason"] in output
    assert legacy["verdict"] not in output
    assert "not_reached" not in call_text(server, "phase_status")
