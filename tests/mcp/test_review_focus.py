"""T25-06: framework controls, review focus and the control rename (synthetic text only)."""

import asyncio
import json
from io import StringIO

import pytest
from mcp.types import ElicitResult, TextContent

from drystone.cli.main import main
from drystone.core.evidence import EvidenceEntry
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.phases.progress import record_resolution, start_phase
from drystone.project.store import create_project, save_language
from tests.mcp.test_confirm import authorize, call_text, confirmation_client
from tests.mcp.test_framework_reference import select
from tests.mcp.test_reading import NOW, save_full_snapshot
from tests.project.test_project_store import make_project

ACCOUNT_SUMMARY = "iam/account_summary"
NETWORK_ACLS = "ec2/network_acls"
VPCS = "ec2/vpcs"


def control_document(**changes):
    document = {
        "framework": "PCI DSS",
        "version": "v4.0.1",
        "controls": [
            {"id": "synthetic:1", "text": "Synthetic frobnication required"},
            {"id": "synthetic:2", "text": "Synthetic unrelated process"},
        ],
    }
    document.update(changes)
    return document


def audit(tmp_path, language="en"):
    project = make_project(framework="PCI DSS v4.0.1", language=language)
    directory = create_project(project, base=tmp_path)
    start_phase(directory, "phase-1")
    return directory, build_server(project.slug, base=tmp_path)


def load_document(tmp_path, server, document, name="reference.json"):
    source = tmp_path / name
    source.write_text(json.dumps(document))
    return call_text(server, "framework_load", {"phase_id": "phase-1"}, callback=select(source))


async def reuse(ctx, params):
    return ElicitResult(action="accept", content={"decision": "reuse"})


def snapshot(directory, *keys, data=None):
    entries = [
        EvidenceEntry(
            key=key,
            region="global",
            status="collected",
            data=(data or {}).get(key, {"synthetic": True}),
            api_calls=("synthetic:Describe",),
            collected_at=NOW,
        )
        for key in keys
    ]
    return save_full_snapshot(directory, make_project(), entries)


def citation(snapshot_name, key):
    return {"snapshot": snapshot_name, "key": key, "region": "global"}


def focused_review(tmp_path, *, language="en", focus=(ACCOUNT_SUMMARY, NETWORK_ACLS)):
    directory, server = audit(tmp_path, language=language)
    document = control_document(review_focus={"evidence": list(focus)})
    assert "Invalid" not in load_document(tmp_path, server, document)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    return directory, server


def propose_item(server, item_id, citations):
    return call_text(
        server,
        "review_item_propose",
        {
            "phase_id": "phase-1",
            "item_id": item_id,
            "basis": "evidence",
            "conclusion": "Synthetic conclusion",
            "citations": citations,
        },
    )


@pytest.mark.parametrize(
    ("mutate", "location"),
    [
        (lambda d: d.update(requirements=d.pop("controls")), "requirements"),
        (lambda d: d["controls"][0].update(extra=1), "controls[0].extra"),
        (lambda d: d["controls"][0].update(requirement=""), "controls[0].requirement"),
        (lambda d: d.update(review_focus={"evidence": []}), "review_focus.evidence"),
        (lambda d: d.update(review_focus={"evidence": [NETWORK_ACLS], "x": 1}), "review_focus.x"),
        (lambda d: d.update(review_focus={"resources": ["acl-1"]}), "review_focus.evidence"),
        (
            lambda d: d["controls"][1].update(
                review_focus={"evidence": [NETWORK_ACLS], "resources": [""]}
            ),
            "controls[1].review_focus.resources[0]",
        ),
    ],
)
def test_control_schema_refuses_unknown_fields_and_empty_values_at_each_level(
    tmp_path, mutate, location
):
    _, server = audit(tmp_path)
    document = control_document()
    mutate(document)
    response = load_document(tmp_path, server, document)
    assert location in response
    assert "Invalid framework reference" in response


@pytest.mark.parametrize(
    ("language", "reason"),
    [("en", "unknown Drystone evidence type"), ("es", "tipo de evidencia de Drystone desconocido")],
)
def test_unknown_evidence_type_is_refused_with_exact_location(tmp_path, language, reason):
    _, server = audit(tmp_path, language=language)
    document = control_document(review_focus={"evidence": [NETWORK_ACLS, "ec2/security_groups"]})
    response = load_document(tmp_path, server, document)
    assert "review_focus.evidence[1]" in response
    assert reason in response
    assert "loaded" not in response.lower()


def test_review_focus_accepts_linked_instance_images(tmp_path):
    _, server = audit(tmp_path)
    document = control_document(review_focus={"evidence": ["ec2/instance_images"]})
    response = load_document(tmp_path, server, document)
    assert "loaded" in response.lower()


def test_resources_missing_from_the_full_snapshot_only_warn(tmp_path):
    directory, server = audit(tmp_path)
    snapshot(directory, NETWORK_ACLS, data={NETWORK_ACLS: {"NetworkAcls": [{"Id": "acl-1"}]}})
    document = control_document(
        controls=[
            {
                "id": "synthetic:1",
                "text": "Synthetic frobnication required",
                "requirement": "Synthetic requirement 1",
                "review_focus": {"evidence": [NETWORK_ACLS], "resources": ["acl-missing"]},
            },
            {"id": "synthetic:2", "text": "Synthetic unrelated process"},
        ],
        review_focus={"evidence": [NETWORK_ACLS], "resources": ["acl-1"]},
    )
    response = load_document(tmp_path, server, document)
    assert "loaded" in response.lower()
    assert response.endswith("acl-missing.")
    assert len(read_logbook(directory).by_type("framework_reference_loaded")) == 1


def test_schema_and_dialog_show_controls_focus_and_valid_evidence_types(tmp_path):
    output = StringIO()
    assert main(["framework", "schema"], out=output) == 0
    text = output.getvalue()
    assert '"controls"' in text and '"review_focus"' in text and '"requirement"' in text
    assert NETWORK_ACLS in text and "inventory/ec2_security_groups" in text

    _, server = audit(tmp_path)
    messages = []

    async def capture(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="cancel")

    call_text(server, "framework_load", {"phase_id": "phase-1"}, callback=capture)
    assert NETWORK_ACLS in messages[0] and '"controls"' in messages[0]


def test_item_outside_review_focus_is_not_proposed_and_stays_pending_in_the_annex(tmp_path):
    directory, server = focused_review(tmp_path)
    snap = snapshot(directory, ACCOUNT_SUMMARY, NETWORK_ACLS)
    assert "outside the review focus" in propose_item(
        server, "1.2", [citation(snap, ACCOUNT_SUMMARY)]
    )
    summary = call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert "Items outside the review focus: 1.2" in summary
    assert not read_logbook(directory).by_type("item_proposed")


def test_item_citing_evidence_outside_focus_is_refused_in_spanish(tmp_path):
    directory, server = focused_review(tmp_path, language="es")
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    refusal = propose_item(server, "1.1", [citation(snap, VPCS)])
    assert "fuera del enfoque de revisión" in refusal
    assert not read_logbook(directory).by_type("item_proposed")
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])
    assert len(read_logbook(directory).by_type("item_proposed")) == 1


def test_finding_citing_evidence_outside_focus_is_refused(tmp_path):
    directory, server = focused_review(tmp_path)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    refusal = call_text(
        server,
        "review_finding_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Synthetic finding",
            "description": "Synthetic observation",
            "severity": "low",
            "citations": [citation(snap, VPCS)],
        },
    )
    assert "outside the review focus" in refusal
    assert not read_logbook(directory).by_type("proposed_finding")


def test_control_focus_replaces_review_focus_for_relations(tmp_path):
    directory, server = audit(tmp_path)
    document = control_document(
        review_focus={"evidence": [ACCOUNT_SUMMARY]},
        controls=[
            {
                "id": "synthetic:1",
                "text": "Synthetic frobnication required",
                "review_focus": {"evidence": [NETWORK_ACLS]},
            },
            {"id": "synthetic:2", "text": "Synthetic unrelated process"},
        ],
    )
    assert "loaded" in load_document(tmp_path, server, document).lower()
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    snap = snapshot(directory, ACCOUNT_SUMMARY)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])
    base = {
        "phase_id": "phase-1",
        "state": "not_determinable",
        "explanation": "Synthetic AWS evidence does not establish approval",
        "item_ids": ["1.1"],
    }
    refusal = call_text(
        server, "review_relation_propose", {**base, "requirement_id": "synthetic:1"}
    )
    assert "outside the review focus" in refusal
    assert "synthetic:2" in call_text(
        server, "review_relation_propose", {**base, "requirement_id": "synthetic:2"}
    )


def test_spanish_annex_and_renamed_tool_speak_of_controls(tmp_path):
    directory, server = audit(tmp_path, language="es")
    load_document(tmp_path, server, control_document())
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    for item in get_phase("phase-1").items:
        record_resolution(directory, "phase-1", item.id, "not_applicable", reason="Synthetic scope")
    call_text(
        server,
        "review_annex_record",
        {"phase_id": "phase-1", "requirement_ids": ["synthetic:1", "synthetic:2"]},
    )
    summary = call_text(server, "review_run_summary", {"phase_id": "phase-1"})
    assert (
        "Controles normativos no revisados (solo ids): pci-dss:synthetic:1, pci-dss:synthetic:2"
        in summary
    )
    assert "Synthetic frobnication" in call_text(server, "framework_control", {"id": "synthetic:1"})


def test_pre_rename_reference_is_refused_with_a_clear_message(tmp_path):
    directory, server = audit(tmp_path)
    legacy = {
        "reference": {
            "framework": "PCI DSS",
            "version": "v4.0.1",
            "requirements": [{"id": "synthetic:1", "text": "Synthetic frobnication required"}],
        },
        "source_hash": "a" * 64,
        "loaded_at": NOW.isoformat(),
    }
    path = directory / "framework_references" / "phase-1.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(legacy))
    response = call_text(server, "framework_load", {"phase_id": "phase-1"}, callback=reuse)
    assert "requirements" in response and "controls" in response
    assert not read_logbook(directory).by_type("framework_reference_loaded")


@pytest.mark.parametrize(
    ("kind", "start", "target", "stale_text"),
    [
        ("item", "en", "es", "La propuesta cambió; solicite la decisión de nuevo"),
        ("item", "es", "en", "Proposal changed; request the decision again"),
        ("relation", "en", "es", "La relación cambió; solicite la decisión de nuevo"),
        ("relation", "es", "en", "Relation changed; request the decision again"),
    ],
)
def test_wire_level_stale_decision_reaches_its_own_localized_message(
    tmp_path, kind, start, target, stale_text
):
    directory, server = audit(tmp_path, language=start)
    load_document(tmp_path, server, control_document())
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    if kind == "item":
        call_text(
            server,
            "review_item_propose",
            {"phase_id": "phase-1", "item_id": "1.1", "basis": "limitation", "reason": "Gap"},
        )
        proposal = read_logbook(directory).by_type("item_proposed")[-1].entry
        tool, args = "review_item_accept", {"proposal_id": proposal.id}
    else:
        call_text(
            server,
            "review_relation_propose",
            {
                "phase_id": "phase-1",
                "requirement_id": "synthetic:1",
                "state": "not_determinable",
                "explanation": "Synthetic explanation",
                "item_ids": ["1.1"],
            },
        )
        proposal = read_logbook(directory).by_type("review_relation_proposed")[-1].entry
        tool, args = "review_relation_accept", {"proposal_id": proposal.id}

    async def unexpected(_ctx, _params):
        pytest.fail("the first round must suspend for input, not open a dialog")

    async def two_rounds():
        async with confirmation_client(server, "2026-07-28", callback=unexpected) as client:
            pending = await client.session.call_tool(tool, args, allow_input_required=True)
            (key,) = pending.input_requests
            # The question was rendered in English; the project switches before the answer.
            save_language(directory.name, target, base=tmp_path)
            return await client.session.call_tool(
                tool,
                args,
                request_state=pending.request_state,
                input_responses={
                    key: ElicitResult(action="accept", content={"decision": "Confirm"})
                },
            )

    result = asyncio.run(two_rounds())
    assert "\n".join(p.text for p in result.content if isinstance(p, TextContent)) == stale_text
    decided = "item_reviewed" if kind == "item" else "review_relation_accepted"
    assert not read_logbook(directory).by_type(decided)


@pytest.mark.parametrize("kind", ["item", "relation", "run"])
def test_spanish_required_refusal_is_localized(tmp_path, kind):
    directory, server = audit(tmp_path, language="es")
    load_document(tmp_path, server, control_document())
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    call_text(
        server,
        "review_item_propose",
        {"phase_id": "phase-1", "item_id": "1.1", "basis": "limitation", "reason": "Gap"},
    )
    call_text(
        server,
        "review_relation_propose",
        {
            "phase_id": "phase-1",
            "requirement_id": "synthetic:1",
            "state": "not_determinable",
            "explanation": "Synthetic explanation",
            "item_ids": ["1.1"],
        },
    )
    item = read_logbook(directory).by_type("item_proposed")[-1].entry
    relation = read_logbook(directory).by_type("review_relation_proposed")[-1].entry
    tool, args = {
        "item": ("review_item_accept", {"proposal_id": item.id}),
        "relation": ("review_relation_accept", {"proposal_id": relation.id}),
        "run": ("review_run_accept_all", {"phase_id": "phase-1"}),
    }[kind]
    refusal = call_text(server, tool, args)
    assert refusal == "requiere confirmación del auditor"


ACLS_INVENTORY = "inventory/ec2_network_acls"


@pytest.mark.parametrize(
    ("network_acl", "accepted"),
    [("acl-1", True), ("acl-2", False)],
)
def test_resource_scope_requires_the_cited_entry_to_name_a_listed_resource(
    tmp_path, network_acl, accepted
):
    directory, server = audit(tmp_path)
    document = control_document(review_focus={"evidence": [ACLS_INVENTORY], "resources": ["acl-1"]})
    assert "Invalid" not in load_document(tmp_path, server, document)
    run = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    assert "Review focus" in run and ACLS_INVENTORY in run
    snap = snapshot(
        directory,
        ACLS_INVENTORY,
        data={ACLS_INVENTORY: {"NetworkAcls": [{"NetworkAclId": network_acl}]}},
    )
    response = propose_item(server, "1.3", [citation(snap, ACLS_INVENTORY)])
    assert bool(read_logbook(directory).by_type("item_proposed")) is accepted
    assert ("outside the review focus" in response) is not accepted


def end_run(server, decision="Confirm"):
    async def answer(ctx, params):
        return ElicitResult(action="accept", content={"decision": decision})

    return call_text(server, "review_run_end", {"phase_id": "phase-1"}, callback=answer)


def stored_loads(directory):
    return len(read_logbook(directory).by_type("framework_reference_loaded"))


ENDED_EN = "pending proposal of an ended review run: the framework reference changed"
ENDED_ES = "propuesta pendiente de una ejecución terminada: la referencia normativa cambió"


async def confirm_decision(ctx, params):
    return ElicitResult(action="accept", content={"decision": "Confirm"})


def test_pending_proposal_of_an_ended_focused_run_is_rejected_now_or_accepted_in_a_new_run(
    tmp_path,
):
    directory, server = focused_review(tmp_path)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])
    # 1.7 has no evidence, so its limitation proposal stays inside the focus.
    call_text(
        server,
        "review_item_propose",
        {"phase_id": "phase-1", "item_id": "1.7", "basis": "limitation", "reason": "Gap"},
    )
    first, second = [row.entry for row in read_logbook(directory).by_type("item_proposed")]
    end_run(server)
    assert "loaded" in load_document(tmp_path, server, control_document()).lower()
    refused = call_text(
        server, "review_item_accept", {"proposal_id": first.id}, callback=confirm_decision
    )
    assert ENDED_EN in refused
    assert not read_logbook(directory).by_type("item_reviewed")
    rejected = call_text(
        server, "review_item_reject", {"proposal_id": first.id}, callback=confirm_decision
    )
    assert ENDED_EN not in rejected
    assert read_logbook(directory).by_type("item_proposal_rejected")
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    accepted = call_text(
        server, "review_item_accept", {"proposal_id": second.id}, callback=confirm_decision
    )
    assert ENDED_EN not in accepted
    assert read_logbook(directory).by_type("item_reviewed")


@pytest.mark.parametrize(("language", "message"), [("en", ENDED_EN), ("es", ENDED_ES)])
def test_accept_of_an_ended_run_proposal_is_refused_in_both_languages(tmp_path, language, message):
    directory, server = focused_review(tmp_path, language=language)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])
    proposal = read_logbook(directory).by_type("item_proposed")[-1].entry
    end_run(server)
    load_document(tmp_path, server, control_document())
    assert message in call_text(
        server, "review_item_accept", {"proposal_id": proposal.id}, callback=confirm_decision
    )


@pytest.mark.parametrize(
    ("language", "expected"),
    [
        ("en", "a review run is open for this phase"),
        ("es", "hay una ejecución de revisión abierta"),
    ],
)
def test_resuming_an_open_run_says_the_reference_cannot_change(tmp_path, language, expected):
    _, server = focused_review(tmp_path, language=language)
    response = call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=cancel)
    assert expected in response


def test_proposal_after_an_end_and_unfocused_reload_names_the_closed_run(tmp_path):
    directory, server = focused_review(tmp_path)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    end_run(server)
    load_document(tmp_path, server, control_document())
    result = propose_item(server, "1.2", [citation(snap, VPCS)])
    assert "no review run is open for this phase" in result
    assert ENDED_EN not in result


def test_06r_unfocused_reload_of_a_focused_open_run_is_refused(tmp_path):
    directory, server = focused_review(tmp_path)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    loads = stored_loads(directory)
    response = load_document(tmp_path, server, control_document())
    assert "a review run is open for this phase" in response
    assert stored_loads(directory) == loads
    assert "outside the review focus" in propose_item(server, "1.1", [citation(snap, VPCS)])
    assert not read_logbook(directory).by_type("item_proposed")


def test_06rr_focused_load_during_an_items_only_run_is_refused(tmp_path):
    directory, server = audit(tmp_path)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=authorize_start)
    response = load_document(
        tmp_path, server, control_document(review_focus={"evidence": [ACCOUNT_SUMMARY]})
    )
    assert "a review run is open for this phase" in response
    assert stored_loads(directory) == 0


def test_06rrr_items_only_run_cannot_take_a_focused_then_an_unfocused_reference(tmp_path):
    directory, server = audit(tmp_path)
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=authorize_start)
    load_document(tmp_path, server, control_document(review_focus={"evidence": [ACCOUNT_SUMMARY]}))
    response = load_document(tmp_path, server, control_document())
    assert "a review run is open for this phase" in response
    assert stored_loads(directory) == 0


def test_start_dialog_is_not_offered_while_a_run_is_open(tmp_path):
    directory, server = focused_review(tmp_path)
    messages = []

    async def capture(ctx, params):
        messages.append(params.message)
        return ElicitResult(action="cancel")

    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=capture)
    assert not messages
    assert len(read_logbook(directory).by_type("review_run_started")) == 1


def test_ending_a_run_needs_auditor_confirmation_then_a_reference_loads_and_a_new_run_starts(
    tmp_path,
):
    directory, server = focused_review(tmp_path)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])
    end_run(server, decision="Cancel")
    assert not read_logbook(directory).by_type("review_run_ended")
    assert "a review run is open for this phase" in load_document(
        tmp_path, server, control_document()
    )
    assert "Review run ended" in end_run(server)
    assert len(read_logbook(directory).by_type("review_run_ended")) == 1
    assert "No review run is open" in end_run(server)
    assert "no review run is open for this phase" in propose_item(
        server, "1.2", [citation(snap, ACCOUNT_SUMMARY)]
    )
    # The undecided proposal stays pending and remains decidable.
    proposal = read_logbook(directory).by_type("item_proposed")[-1].entry
    assert "loaded" in load_document(tmp_path, server, control_document()).lower()
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    assert len(read_logbook(directory).by_type("review_run_started")) == 2
    assert proposal.id in call_text(server, "review_run_summary", {"phase_id": "phase-1"})


@pytest.mark.parametrize(
    "kind",
    [
        "item_accept",
        "relation_accept",
        "finding_accept",
        "run_accept",
        "item_propose",
        "finding_propose",
        "relation_propose",
        "question",
    ],
)
def test_focus_is_rechecked_and_nothing_is_written_after_a_reference_change(tmp_path, kind):
    directory, server = audit(tmp_path)
    load_document(tmp_path, server, control_document())
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=reuse)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    propose_item(server, "1.1", [citation(snap, ACCOUNT_SUMMARY)])
    call_text(
        server,
        "review_relation_propose",
        {
            "phase_id": "phase-1",
            "requirement_id": "synthetic:2",
            "state": "not_determinable",
            "explanation": "Synthetic explanation",
            "item_ids": ["1.1"],
        },
    )
    call_text(
        server,
        "review_finding_propose",
        {
            "phase_id": "phase-1",
            "item_id": "1.1",
            "title": "Synthetic finding",
            "description": "Synthetic observation",
            "severity": "low",
            "citations": [citation(snap, VPCS)],
        },
    )
    finding = next(iter(read_logbook(directory).findings().values())).proposal
    proposal = read_logbook(directory).by_type("item_proposed")[-1].entry
    relation = read_logbook(directory).by_type("review_relation_proposed")[-1].entry
    # The run ends; the reference is then replaced after the proposals were made unfocused.
    end_run(server)
    response = load_document(
        tmp_path, server, control_document(review_focus={"evidence": [ACCOUNT_SUMMARY]})
    )
    assert "loaded" in response.lower()
    before = len(read_logbook(directory).entries)

    async def accept(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Confirm"})

    calls = {
        "item_accept": ("review_item_accept", {"proposal_id": proposal.id}),
        "relation_accept": ("review_relation_accept", {"proposal_id": relation.id}),
        "finding_accept": ("finding_accept", {"finding_id": finding.finding_id}),
        "run_accept": ("review_run_accept_all", {"phase_id": "phase-1"}),
        "item_propose": (
            "review_item_propose",
            {
                "phase_id": "phase-1",
                "item_id": "1.2",
                "basis": "evidence",
                "citations": [citation(snap, ACCOUNT_SUMMARY)],
            },
        ),
        "finding_propose": (
            "review_finding_propose",
            {
                "phase_id": "phase-1",
                "item_id": "1.1",
                "title": "T",
                "description": "D",
                "severity": "low",
                "citations": [citation(snap, ACCOUNT_SUMMARY)],
            },
        ),
        "relation_propose": (
            "review_relation_propose",
            {
                "phase_id": "phase-1",
                "requirement_id": "synthetic:1",
                "state": "not_determinable",
                "explanation": "E",
                "item_ids": ["1.1"],
            },
        ),
        "question": (
            "review_item_question",
            {"phase_id": "phase-1", "item_id": "1.3", "question": "Q?", "reason": "R"},
        ),
    }
    tool, arguments = calls[kind]

    async def authorize_finding(ctx, params):
        # finding_accept needs only the explicit accept decision.
        return authorize(params.message)

    callback = authorize_finding if tool == "finding_accept" else accept
    result = call_text(server, tool, arguments, callback=callback)
    if kind.endswith("accept") or kind.endswith("accept_all"):
        assert ENDED_EN in result
    else:
        # Proposals stop at the ended run before its focus is checked.
        assert "no review run is open for this phase" in result
    assert len(read_logbook(directory).entries) == before


def test_guidance_states_the_focus_reading_in_both_languages(tmp_path):
    output = StringIO()
    assert main(["framework", "schema"], out=output) == 0
    assert "Focus rule:" in output.getvalue() and "Regla de enfoque:" in output.getvalue()
    for language, rule in (("en", "Focus rule:"), ("es", "Regla de enfoque:")):
        directory, server = audit(tmp_path / language, language=language)
        messages = []

        async def capture(ctx, params, sink=messages):
            sink.append(params.message)
            return ElicitResult(action="cancel")

        call_text(server, "framework_load", {"phase_id": "phase-1"}, callback=capture)
        assert rule in messages[0]


async def cancel(ctx, params):
    return ElicitResult(action="cancel")


async def authorize_start(ctx, params):
    # Cancel no longer starts a review. The start dialog asks for the framework reference
    # decision; "without" starts the items-only run this group needs.
    return ElicitResult(action="accept", content={"decision": "without"})


def test_items_only_run_follows_a_stored_focus(tmp_path):
    directory, server = audit(tmp_path)
    load_document(tmp_path, server, control_document(review_focus={"evidence": [ACCOUNT_SUMMARY]}))
    call_text(server, "automatic_phase_review", {"phase_id": "phase-1"}, callback=authorize_start)
    snap = snapshot(directory, ACCOUNT_SUMMARY, VPCS)
    assert "outside the review focus" in propose_item(server, "1.2", [citation(snap, VPCS)])
    assert not read_logbook(directory).by_type("item_proposed")


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "kind",
    ["item", "question", "finding", "relation"],
)
def test_assistant_proposals_refuse_without_an_open_review_run(tmp_path, kind, language):
    directory, server = audit(tmp_path, language=language)
    snap = snapshot(directory, ACCOUNT_SUMMARY)
    tool, arguments = {
        "item": (
            "review_item_propose",
            {"phase_id": "phase-1", "item_id": "1.1", "basis": "limitation", "reason": "Gap"},
        ),
        "question": (
            "review_item_question",
            {"phase_id": "phase-1", "item_id": "1.1", "question": "Q?", "reason": "R"},
        ),
        "finding": (
            "review_finding_propose",
            {
                "phase_id": "phase-1",
                "item_id": "1.1",
                "title": "T",
                "description": "D",
                "severity": "low",
                "citations": [citation(snap, ACCOUNT_SUMMARY)],
            },
        ),
        "relation": (
            "review_relation_propose",
            {
                "phase_id": "phase-1",
                "requirement_id": "synthetic:1",
                "state": "not_determinable",
                "explanation": "E",
                "item_ids": ["1.1"],
            },
        ),
    }[kind]
    expected = (
        "no review run is open for this phase"
        if language == "en"
        else "no hay ejecución de revisión abierta para esta fase"
    )
    before = len(read_logbook(directory).entries)
    assert expected in call_text(server, tool, arguments)
    assert len(read_logbook(directory).entries) == before
