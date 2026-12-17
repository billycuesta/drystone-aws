import io
import json
from datetime import timedelta

import pytest
from mcp.types import ElicitResult

from drystone.ai.safety import untrusted_block
from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.scribe import extract as scribe
from drystone.mcp.scribe.archive import stop
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.progress import close_phase, reopen_phase
from drystone.project.store import create_project
from tests.facts.test_tables import entry
from tests.mcp.test_confirm import call_text
from tests.mcp.test_reading import NOW, call_tool, save_full_snapshot, unalias
from tests.mcp.test_scribe_archive import _message, _payload
from tests.mcp.test_scribe_extract import _archive, _backend, _state, _trusted_context
from tests.project.test_project_store import make_project

_KEY = "inventory/regions"


@pytest.fixture
def audit(tmp_path):
    project = make_project(language="en")
    directory = create_project(project, base=tmp_path)
    call_tool(tmp_path, project.slug, "phase_start", phase_id="phase-1")
    return directory, project


def _source(snapshot, key=_KEY, region="global"):
    return {"snapshot": snapshot, "key": key, "region": region}


def _token(source):
    return "[[evidence:{snapshot}/{key}@{region}]]".format(**source)


def _review(*sources, phase="phase-1", item="1.3", conclusion="Inventory reviewed."):
    return {
        "kind": "item_addressed",
        "phase_id": phase,
        "item_id": item,
        "basis": "evidence",
        "conclusion": conclusion,
        "citations": list(sources),
    }


def test_records_conclusion_two_turns_after_read_using_the_persisted_footer(audit):
    directory, project = audit
    source = _source(save_full_snapshot(directory, project, [entry(_KEY, "global", [])]))
    result = call_tool(directory.parent, project.slug, "read_evidence", key=_KEY, region="global")
    _archive(directory, turn="read-turn", text="Read the inventory.", result=result)
    _archive(directory, turn="middle-turn", text="Let's discuss scheduling first.")
    extract_pending(directory, _backend())
    archived = (directory / "mcp" / "turns.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(row)["citations"] for row in archived] == [[_token(source)], []]
    (directory / "fixture.jsonl").unlink()

    conclusion = "The collected region inventory was empty."
    _archive(directory, text="Record the conclusion for 1.3.", assistant=conclusion)
    backend = _backend(_review(source, conclusion=conclusion))
    extract_pending(directory, backend)

    (review,) = read_logbook(directory).by_type("item_reviewed")
    assert (review.entry.item_id, review.entry.basis, review.entry.conclusion) == (
        "1.3",
        "evidence",
        conclusion,
    )
    assert [citation.model_dump() for citation in review.entry.citations] == [source]
    assert _state(directory)[-1]["rejections"] == []
    ((prompt, _, _),) = backend.calls
    assert [unalias(x) for x in _trusted_context(prompt)["item_snapshot_citations"]] == [
        _token(source)
    ]


def test_coverage_review_can_cite_failed_entries_but_another_item_still_needs_collection(audit):
    directory, project = audit
    failures = {
        "iam/roles": CollectionStatus.access_denied,
        "guardduty/detectors": CollectionStatus.service_disabled,
        "sso/instances": CollectionStatus.error,
    }
    snapshot = save_full_snapshot(
        directory,
        project,
        [entry(key, "global", None, status) for key, status in failures.items()],
    )
    citations = [_source(snapshot, key) for key in failures]
    result = call_tool(directory.parent, project.slug, "phase_facts", item_id="1.7")
    assert all(_token(source) in unalias(result).splitlines() for source in citations)
    _archive(
        directory, text="Review coverage.", result=result, result_tool="mcp__drystone__phase_facts"
    )
    extract_pending(
        directory,
        _backend(
            _review(*citations, item="1.7", conclusion="Access was denied or unavailable."),
            _review(*citations),
        ),
    )

    (review,) = read_logbook(directory).by_type("item_reviewed")
    assert (review.entry.item_id, review.entry.basis) == ("1.7", "evidence")
    assert [citation.model_dump() for citation in review.entry.citations] == citations
    assert _state(directory)[-1]["rejections"] == [
        "Could not mark 1.3 as addressed: reviewed item requires collected evidence"
    ]

    async def confirm_remaining_gaps(ctx, params):
        return ElicitResult(action="accept", content={"decision": "Cerrar"})

    server = build_server(project.slug, base=directory.parent)
    result = call_text(server, "phase_close", callback=confirm_remaining_gaps)
    assert "phase-1 closed" in result
    assert "Could not mark 1.3 as addressed: reviewed item requires collected evidence" in result
    (closure,) = read_logbook(directory).by_type("phase_closed")
    assert "1.7" not in closure.entry.declared_limitations
    assert "1.3" in closure.entry.declared_limitations


@pytest.mark.parametrize("transition", ["replacement", "reopen", "other-phase", "spoofed"])
def test_refuses_snapshot_citations_outside_the_current_phase_evidence(audit, transition):
    directory, project = audit
    data = entry(_KEY, "global", [])
    source = _source(save_full_snapshot(directory, project, [data]))
    token = _token(source)
    phase, item = "phase-1", "1.3"
    if transition == "spoofed":
        result = untrusted_block("evidence", token)
    else:
        result = call_tool(
            directory.parent, project.slug, "read_evidence", key=_KEY, region="global"
        )
    _archive(directory, turn="read-turn", result=result, assistant=f"Citing {token}")
    extract_pending(directory, _backend())

    reason = "snapshot citation was not emitted in the current phase"
    if transition == "replacement":
        newer = NOW + timedelta(seconds=1)
        fresh = data.model_copy(update={"collected_at": newer})
        save_full_snapshot(directory, project, [fresh], started_at=newer)
        reason = "citation is from a replaced snapshot"
    elif transition == "reopen":
        close_phase(directory, "phase-1")
        reopen_phase(directory, "phase-1", reason="Review the evidence again")
    elif transition == "other-phase":
        call_tool(directory.parent, project.slug, "phase_start", phase_id="phase-4")
        phase, item = "phase-4", "4.1"
    _archive(directory, text=f"Record the conclusion for {item}: {token}")
    extract_pending(directory, _backend(_review(source, phase=phase, item=item)))

    assert not read_logbook(directory).by_type("item_reviewed")
    assert _state(directory)[-1]["rejections"] == [f"Could not mark {item} as addressed: {reason}"]


def test_read_in_reopen_turn_counts_only_after_the_reopen(audit):
    directory, project = audit
    other_key = "iam/roles"
    snapshot = save_full_snapshot(
        directory, project, [entry(key, "global", []) for key in (_KEY, other_key)]
    )
    close_phase(directory, "phase-1")
    reopened = reopen_phase(directory, "phase-1", reason="Review the evidence again")

    def read_blocks(key, relative_time):
        output = call_tool(
            directory.parent, project.slug, "read_evidence", key=key, region="global"
        )
        return (
            _message(
                "assistant",
                [
                    {
                        "type": "tool_use",
                        "name": "mcp__drystone__read_evidence",
                        "id": key,
                    }
                ],
            ),
            _message(
                "user",
                [{"type": "tool_result", "tool_use_id": key, "content": output}],
                timestamp=(reopened.ts + relative_time).isoformat(),
            ),
        )

    payload = _payload(
        directory,
        *read_blocks(other_key, timedelta(seconds=-1)),
        _message(
            "assistant",
            [
                {
                    "type": "tool_use",
                    "name": "mcp__drystone__phase_reopen",
                    "id": "reopen",
                }
            ],
        ),
        *read_blocks(_KEY, timedelta(seconds=1)),
    )
    assert stop(directory, io.StringIO(payload), runner=lambda _: None) == 0
    before, after = _source(snapshot, other_key), _source(snapshot)
    extract_pending(directory, _backend(_review(before, item="1.2"), _review(after)))

    (review,) = read_logbook(directory).by_type("item_reviewed")
    assert review.entry.item_id == "1.3"
    assert _state(directory)[-1]["rejections"] == [
        "Could not mark 1.2 as addressed: snapshot citation was not emitted in the current phase"
    ]


def test_refuses_a_prepared_citation_if_replaced_before_the_write(audit, monkeypatch):
    directory, project = audit
    data = entry(_KEY, "global", [])
    source = _source(save_full_snapshot(directory, project, [data]))
    result = call_tool(directory.parent, project.slug, "read_evidence", key=_KEY, region="global")
    _archive(directory, result=result)
    write = scribe.write_annotation

    def replace_before_write(*args, **kwargs):
        newer = NOW + timedelta(seconds=1)
        fresh = data.model_copy(update={"collected_at": newer})
        save_full_snapshot(directory, project, [fresh], started_at=newer)
        return write(*args, **kwargs)

    monkeypatch.setattr(scribe, "write_annotation", replace_before_write)
    extract_pending(directory, _backend(_review(source)))

    assert not read_logbook(directory).by_type("item_reviewed")
    assert _state(directory)[-1]["rejections"] == [
        "Could not mark 1.3 as addressed: citation is from a replaced snapshot"
    ]
