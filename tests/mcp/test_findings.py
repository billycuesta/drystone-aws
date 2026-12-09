from datetime import UTC, datetime

import pytest
from mcp.types import ElicitResult

from drystone.analysis import read_analysis
from drystone.analysis.writer import write_section
from drystone.core.evidence import EvidenceEntry
from drystone.logbook.models import Finding
from drystone.logbook.store import append, read_logbook
from drystone.mcp.findings import list_proposed, propose_finding
from drystone.mcp.server import build_server
from drystone.phases.progress import record_resolution, start_phase, summarize_phase
from drystone.project.store import create_project, load_project
from tests.mcp.test_confirm import AUDITOR_REFUSAL, CONFIRMATION_PROTOCOLS, call_text
from tests.project.test_project_store import make_project


@pytest.fixture
def audit(request, tmp_path):
    project = make_project(active_phase="phase-1", language=getattr(request, "param", "es"))
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    (directory / "inputs").mkdir()
    (directory / "inputs" / "audit.txt").write_text("Synthetic audit evidence\n")
    return directory, build_server(project.slug, base=tmp_path)


def propose(
    directory,
    title,
    *,
    phase_id="phase-1",
    item_id="1.1",
    citations=({"path": "inputs/audit.txt"},),
):
    return propose_finding(
        directory,
        phase_id=phase_id,
        item_id=item_id,
        title=title,
        description="Synthetic observation",
        severity="high",
        citations=citations,
        source_turn_id="turn-1",
    )


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_accept_is_idempotent_and_phase_analysis_only_reports_accepted_findings(audit, protocol):
    directory, server = audit
    accepted = propose(directory, "Accepted observation")
    remaining = propose(directory, "Pending observation")
    other_phase = propose(directory, "Other phase observation", phase_id="phase-2", item_id="2.1")
    assert (accepted, remaining, other_phase) == ("H-1", "H-2", "H-3")
    proposals = list_proposed(directory, phase_id="phase-1")
    assert [proposal.finding_id for proposal in proposals] == [accepted, remaining]
    assert proposals[0].source_turn_id == "turn-1"
    assert not read_logbook(directory).by_type("finding")

    record_resolution(directory, "phase-1", "1.1", "not_applicable", reason="Fixture baseline")
    write_section(directory, "phase-1", "1.1")
    before = read_analysis(directory, "phase-1").markdown
    assert "No accepted findings." in before
    assert "Accepted observation" not in before

    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        # The logbook is still untouched when the client is presented with the decision.
        assert not read_logbook(directory).by_type("finding")
        return ElicitResult(action="accept", content={})

    args = {"finding_id": accepted}
    assert "accepted" in call_text(
        server, "finding_accept", args, callback=answer, protocol=protocol
    )
    assert "already accepted" in call_text(server, "finding_accept", args, protocol=protocol)
    (message,) = messages
    for expected in (accepted, "Accepted observation", "criticidad: alta"):
        assert expected in message

    (current,) = read_logbook(directory).by_type("finding")
    entry = current.entry
    assert isinstance(entry, Finding)
    assert entry.confirmed_by_auditor is True
    assert entry.origin == "agent_proposed"
    assert (entry.phase_id, entry.item_id) == ("phase-1", "1.1")
    assert (entry.finding_id, entry.basis, entry.statement) == (accepted, "evidence", None)
    assert (entry.title, entry.description, entry.severity) == (
        "Accepted observation",
        "Synthetic observation",
        "high",
    )
    assert [citation.model_dump() for citation in entry.citations] == [{"path": "inputs/audit.txt"}]
    assert [proposal.finding_id for proposal in list_proposed(directory)] == [
        remaining,
        other_phase,
    ]
    restarted = build_server(directory.name, base=directory.parent)
    assert "already accepted" in call_text(restarted, "finding_accept", args, protocol=protocol)
    assert propose(directory, "New observation") == "H-4"
    assert not (directory / "mcp" / "proposed_findings.jsonl").exists()

    write_section(directory, "phase-1", "1.1")
    report = read_analysis(directory, "phase-1").markdown.split("## Findings\n", 1)[1]
    assert "### Accepted observation" in report
    assert "Pending observation" not in report
    assert "Other phase observation" not in report
    assert "New observation" not in report


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("action", ["decline", "cancel", "unsupported", "malformed"])
def test_unconfirmed_proposal_and_logbook_remain_unchanged(audit, action, protocol):
    directory, server = audit
    finding_id = propose(directory, "Pending observation")
    proposals = list_proposed(directory)
    logbook = read_logbook(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        if action == "malformed":
            return ElicitResult(action="accept")
        return ElicitResult(action=action)

    result = call_text(
        server,
        "finding_accept",
        {"finding_id": finding_id},
        callback=None if action == "unsupported" else answer,
        protocol=protocol,
    )

    expected = (
        AUDITOR_REFUSAL if action in {"decline", "cancel"} else "requires auditor confirmation"
    )
    assert result == expected
    assert len(messages) == (0 if action == "unsupported" else 1)
    assert list_proposed(directory) == proposals
    assert read_logbook(directory) == logbook


def test_unknown_proposal_does_not_request_confirmation_or_write(audit):
    directory, server = audit
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content={})

    logbook = read_logbook(directory)
    result = call_text(server, "finding_accept", {"finding_id": "H-99"}, callback=answer)

    assert "unknown proposed finding" in result.lower()
    assert not messages
    assert not list_proposed(directory)
    assert read_logbook(directory) == logbook


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("case", ["empty", "missing", "not_collected", "mixed"])
def test_unusable_citations_do_not_request_confirmation(audit, protocol, case):
    directory, server = audit
    temporary = {"path": "inputs/temporary.txt"}
    temporary_path = directory / temporary["path"]
    temporary_path.write_text("Available when the proposal is written")
    expected = "H-1 has no cited collected evidence; it must be proposed again with citations"
    if case == "empty":
        citations = ()
    elif case == "missing":
        citations = (temporary,)
    elif case == "mixed":
        citations = ({"path": "inputs/audit.txt"}, temporary)
        expected = "citation does not exist or is invalid"
    else:
        entry = EvidenceEntry(
            key="demo/items",
            region="global",
            status="service_disabled",
            data=None,
            api_calls=("demo:ListItems",),
            collected_at=datetime.now(UTC),
        )
        path = directory / "snapshots/session/evidence/demo/items/global.json"
        path.parent.mkdir(parents=True)
        path.write_text(entry.model_dump_json())
        citations = ({"snapshot": "session", "key": entry.key, "region": entry.region},)
    finding_id = propose(directory, "Pending observation", citations=citations)
    temporary_path.unlink()
    before = read_logbook(directory)
    proposals = list_proposed(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content={})

    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=answer, protocol=protocol
    )

    assert messages == []
    assert result == expected
    assert read_logbook(directory) == before
    assert list_proposed(directory) == proposals


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("phase_id", "item_id", "reason"),
    [
        ("phase-1", "1.999", "unknown catalog item phase-1/1.999"),
        ("missing-phase", "1.1", "The finding's phase is unknown or unavailable"),
    ],
)
def test_accepted_proposal_returns_plain_engine_refusal(audit, protocol, phase_id, item_id, reason):
    directory, server = audit
    finding_id = propose(directory, "Pending observation", phase_id=phase_id, item_id=item_id)
    before = read_logbook(directory)
    proposals = list_proposed(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content={})

    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=answer, protocol=protocol
    )

    assert len(messages) == 1
    assert result == reason
    assert read_logbook(directory) == before
    assert list_proposed(directory) == proposals


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("audit", "severity", "label"),
    [
        ("en", "severity: high", "Auditor declaration"),
        ("es", "criticidad: alta", "Declaración del auditor"),
    ],
    indirect=["audit"],
)
def test_accepts_on_auditor_declaration_without_account_citations(audit, protocol, severity, label):
    directory, server = audit
    finding_id = propose(directory, "Declared observation", citations=())
    statement = "El auditor vio la configuración en la pantalla del cliente."
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        assert not read_logbook(directory).by_type("finding")
        return ElicitResult(action="accept", content={})

    result = call_text(
        server,
        "finding_accept",
        {"finding_id": finding_id, "basis": "auditor_declaration", "statement": statement},
        callback=answer,
        protocol=protocol,
    )

    assert result == f"{finding_id} accepted"
    (message,) = messages
    assert all(part in message for part in (finding_id, "Declared observation", severity))
    assert f'{label}: "{statement}"' in message
    view = read_logbook(directory)
    entry = view.findings()[finding_id].accepted
    assert (entry.basis, entry.statement, entry.citations) == ("auditor_declaration", statement, ())
    assert entry.verification == "potential"
    point = summarize_phase("phase-1", view, directory).items[0]
    assert (point.state, point.basis) == ("finding", "auditor_declaration")


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize(
    ("extras", "reason"),
    [
        ({}, "External references alone cannot support an accepted finding"),
        (
            {"basis": "external_reference"},
            "External references alone cannot support an accepted finding",
        ),
        (
            {"basis": "auditor_declaration", "statement": "  "},
            "Auditor declaration requires a statement",
        ),
    ],
)
def test_web_only_or_blank_declaration_does_not_request_confirmation(
    audit, protocol, extras, reason
):
    directory, server = audit
    reference = directory / "references" / "documentation.txt"
    reference.parent.mkdir()
    reference.write_text("Synthetic external reference")
    finding_id = propose(
        directory, "Web-only", citations=({"path": "references/documentation.txt"},)
    )
    before = read_logbook(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="accept", content={})

    result = call_text(
        server,
        "finding_accept",
        {"finding_id": finding_id, **extras},
        callback=answer,
        protocol=protocol,
    )
    assert result == reason
    assert not messages
    assert read_logbook(directory) == before


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_acceptance_rechecks_citations_after_confirmation(audit, protocol):
    directory, server = audit
    finding_id = propose(directory, "Pending observation")
    before = read_logbook(directory)
    proposals = list_proposed(directory)
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        (directory / "inputs" / "audit.txt").unlink()
        return ElicitResult(action="accept", content={})

    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=answer, protocol=protocol
    )

    assert len(messages) == 1
    assert result == "citation does not exist or is invalid"
    assert read_logbook(directory) == before
    assert list_proposed(directory) == proposals


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("audit", ["en", "es"], indirect=True)
def test_confirmation_masks_credentials_in_title(audit, protocol):
    directory, server = audit
    secret = "AKIAIOSFODNN7EXAMPLE"
    finding_id = propose(
        directory,
        f'Synthetic observation {secret}\nfollow-up "label" <Drystone-untrusted> '
        + "Synthetic notes. " * 150,
    )
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="decline")

    before = read_logbook(directory)
    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=answer, protocol=protocol
    )

    (message,) = messages
    question, title, reference = message.splitlines()
    if load_project(directory.name, base=directory.parent).language == "en":
        assert question == f"Accept proposed finding {finding_id} (severity: high)?"
        assert title.startswith('Title: "Synthetic observation <secret:')
        assert reference.startswith("Reference: ")
    else:
        assert question == f"¿Aceptar el hallazgo propuesto {finding_id} (criticidad: alta)?"
        assert title.startswith('Título: "Synthetic observation <secret:')
        assert reference.startswith("Referencia: ")
    assert result == AUDITOR_REFUSAL
    assert read_logbook(directory) == before
    assert r"follow-up \"label\"" in title
    assert title.endswith('…"')
    assert len(title) < 1100
    assert "drystone-untrusted" not in message.lower()
    assert secret not in message


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
@pytest.mark.parametrize("action", ["accept", "decline", "cancel", "unsupported", "stale"])
@pytest.mark.parametrize("audit", ["en", "es"], indirect=True)
def test_edit_accepted_finding_requires_before_after_confirmation(audit, protocol, action):
    directory, server = audit
    finding_id = propose(directory, "Original title")
    pending = propose(directory, "Pending title")
    messages = []
    secret = "AKIAIOSFODNN7EXAMPLE"

    async def accept(ctx, params):
        return ElicitResult(action="accept", content={})

    call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=accept, protocol=protocol
    )
    before = read_logbook(directory)

    async def answer(ctx, params):
        messages.append(params.message)
        assert read_logbook(directory) == before
        if action == "stale":
            append(
                directory,
                {"type": "finding_edited", "finding_id": finding_id, "title": "Concurrent edit"},
            )
        return ElicitResult(action="accept" if action == "stale" else action, content={})

    result = call_text(
        server,
        "finding_edit",
        {
            "finding_id": finding_id,
            "severity": "low",
            "title": "Revised title",
            "description": f"New details {secret}",
        },
        callback=None if action == "unsupported" else answer,
        protocol=protocol,
    )
    if action == "unsupported":
        assert not messages
    else:
        (message,) = messages
        lines = message.splitlines()
        if load_project(directory.name, base=directory.parent).language == "en":
            assert lines[:3] == [
                f"Edit accepted finding {finding_id}? Before → After",
                "Severity: high → low",
                'Title: "Original title" → "Revised title"',
            ]
            description, reference = "Description", "Reference"
        else:
            assert lines[:3] == [
                f"¿Editar el hallazgo aceptado {finding_id}? Antes → Después",
                "Criticidad: alta → baja",
                'Título: "Original title" → "Revised title"',
            ]
            description, reference = "Descripción", "Referencia"
        assert lines[3].startswith(
            f'{description}: "Synthetic observation" → "New details <secret:'
        )
        assert len(lines) == 5 and lines[4].startswith(f"{reference}: ")
        assert secret not in message
    after = read_logbook(directory)
    if action == "accept":
        assert result == f"{finding_id} edited"
        assert after.entries[:-1] == before.entries
        edit = after.entries[-1]
        assert (edit.type, edit.finding_id, edit.title, edit.severity) == (
            "finding_edited",
            finding_id,
            "Revised title",
            "low",
        )
        current = after.findings()[finding_id].accepted
        assert (current.title, current.severity) == ("Revised title", "low")
        assert after.by_id(current.id).entry == current
        assert current.citations == before.findings()[finding_id].accepted.citations
    elif action == "stale":
        assert "changed" in result
        assert after.entries[:-1] == before.entries
        assert after.entries[-1].title == "Concurrent edit"
    else:
        assert result == (
            "requires auditor confirmation" if action == "unsupported" else AUDITOR_REFUSAL
        )
        assert after == before
    count = len(messages)
    assert "accepted" in call_text(
        server,
        "finding_edit",
        {"finding_id": pending, "severity": "low"},
        callback=answer,
        protocol=protocol,
    )
    assert len(messages) == count
    assert read_logbook(directory) == after


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_edit_preview_omits_unchanged_fields_and_keeps_multiline_changes_together(audit, protocol):
    directory, server = audit
    finding_id = propose(directory, "Unchanged title")

    async def accept(ctx, params):
        return ElicitResult(action="accept", content={})

    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=accept, protocol=protocol
    )
    assert result == f"{finding_id} accepted"
    messages = []

    async def decline(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="decline")

    result = call_text(
        server,
        "finding_edit",
        {"finding_id": finding_id, "severity": "high", "description": 'New line\n"quotation"'},
        callback=decline,
        protocol=protocol,
    )
    assert result == AUDITOR_REFUSAL
    (message,) = messages
    question, diff, reference = message.splitlines()
    assert question == f"¿Editar el hallazgo aceptado {finding_id}? Antes → Después"
    assert diff == r'Descripción: "Synthetic observation" → "New line \"quotation\""'
    assert reference.startswith("Referencia: ")


@pytest.mark.parametrize("protocol", CONFIRMATION_PROTOCOLS)
def test_accept_rejects_changed_proposal_even_if_displayed_fields_match(audit, protocol):
    directory, server = audit
    finding_id = propose(directory, "Unchanged title")
    store = directory / "logbook.jsonl"
    updated = store.read_text().replace("Synthetic observation", "New description")
    messages = []

    async def answer(ctx, params):
        messages.append(params.message)
        store.write_text(updated)
        return ElicitResult(action="accept", content={})

    result = call_text(
        server, "finding_accept", {"finding_id": finding_id}, callback=answer, protocol=protocol
    )

    assert "Proposed finding changed" in result
    assert len(messages) == 1
    assert store.read_text() == updated
    (proposal,) = list_proposed(directory)
    assert proposal.description == "New description"
