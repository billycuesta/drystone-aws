import asyncio
import re
from pathlib import Path

from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.project.test_project_store import make_project

_CONDUCT = Path(__file__).resolve().parents[2] / "plugins" / "drystone-audit" / "conduct.md"
_TOOL_REFERENCE = re.compile(r"\bmcp__drystone__(\w+)|`(?:mcp__drystone__)?(\w+)`")


async def list_tool_names(server):
    names = set()
    async with Client(InMemoryTransport(server), mode="legacy") as client:
        cursor = None
        while True:
            page = await client.list_tools(cursor=cursor)
            names.update(tool.name for tool in page.tools)
            cursor = page.next_cursor
            if cursor is None:
                return names


def test_conduct_references_exactly_the_tools_available_across_both_modes(tmp_path):
    project = make_project()
    create_project(project, base=tmp_path)
    existing = build_server(project.slug, base=tmp_path)
    pending = build_server("new-audit", base=tmp_path, pending=True)
    available = (
        asyncio.run(list_tool_names(existing))
        | asyncio.run(list_tool_names(pending))
        | {"WebSearch", "WebFetch"}
    )
    conduct = _CONDUCT.read_text(encoding="utf-8")
    mentioned = {qualified or bare for qualified, bare in _TOOL_REFERENCE.findall(conduct)}

    assert mentioned == available, (
        f"Unknown references: {sorted(mentioned - available)}; "
        f"undocumented tools: {sorted(available - mentioned)}"
    )


def test_conduct_uses_the_language_of_each_question_for_answers_and_headings():
    conduct = _CONDUCT.read_text(encoding="utf-8")
    prompt = " ".join(conduct.split())

    assert "Reply in the language of each question" in prompt
    assert "Use the answer's language for all section headings and table column headings" in prompt
    assert "use peninsular Spanish with “tú” and “vosotros”; never use voseo" in prompt
    assert "| Punto | Estado | Qué falta |" not in conduct
    assert "columns for the item, its state, and what is missing" in prompt
    assert "distinguish what you observed, what it means, and what is missing" in prompt


def test_conduct_forbids_suggesting_shell_or_tool_bypasses():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert (
        "Do not seek account evidence through other tools or outside the bound project" in conduct
    )
    assert "Never suggest `!` commands" in conduct
    assert "shell commands" in conduct
    assert "an action outside Drystone's tools as a workaround" in conduct
    assert "If Drystone cannot do what the auditor asks, say so" in conduct


def test_conduct_disambiguates_foto_from_an_attached_image():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "“foto” means Drystone's evidence snapshot (“instantánea”)" in conduct
    assert "unless the auditor has attached an image and is referring to it" in conduct


def test_conduct_limits_web_use_and_distinguishes_web_and_screenshots_from_evidence():
    conduct = _CONDUCT.read_text(encoding="utf-8")
    heading = "## Web references and pasted screenshots\n"

    assert heading in conduct
    section = " ".join(conduct.split(heading, 1)[1].split("\n## ", 1)[0].split())
    assert "Use `WebSearch` and `WebFetch` only for public reference material" in section
    assert "Never put client data in a query or URL" in section
    assert (
        "account IDs, ARNs, resource names, bucket names, IPs, CIDRs, client or person names"
        in section
    )
    assert "Search for concepts instead" in section
    assert "as an external reference with its URL" in section
    assert "never as account evidence or as the sole basis of an accepted finding" in section
    assert (
        "screenshot pasted by the auditor as an auditor declaration, never verified evidence"
        in section
    )


def test_conduct_hides_internal_tool_names_and_uses_plain_language():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Never show internal tool names to the auditor" in conduct
    assert "Say what Drystone will do in plain words" in conduct


def test_conduct_checks_the_evidence_index_and_offers_only_one_approved_live_read():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Use `evidence_index` before reading a key with `read_evidence`" in conduct
    assert (
        "If no relevant key exists, say plainly that Drystone does not collect that evidence"
        in conduct
    )
    assert "offer a single approved live read" in conduct
    assert "Do not run it without the auditor's explicit approval" in conduct


def test_conduct_proposes_explicit_live_reads_even_with_snapshot_data():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert (
        "For an explicit request for a live read, propose the specific read-only command" in conduct
    )
    assert "use `aws_run` to request approval even if the snapshot contains related data" in conduct
    assert (
        "Mention snapshot data as context only, never as a substitute for the live read" in conduct
    )
    assert "Request one command at a time" in conduct
    assert "approve that exact command in Drystone's dialog" in conduct
    assert "If approval is declined or unavailable, do not run it" in conduct


def test_conduct_treats_an_item_when_asked_and_flags_gaps_without_deferring():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert (
        "When the auditor explicitly asks to treat an item, do so with the available basis"
        in conduct
    )
    assert "Cite the collected evidence for what it supports" in conduct
    assert "state what remains unverified" in conduct
    assert "use a limitation with a reason" in conduct
    assert "without making the declaration a prerequisite for treatment" in conduct
    assert "Do not ask the auditor to accept that conclusion in a separate turn" in conduct


def test_conduct_suggests_a_next_step_only_if_it_adds_information_the_auditor_needs():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Suggest a next step only when it adds information the auditor needs" in conduct
    assert "do not append a next step by default" in conduct
    assert "exactly one suggested next step" not in conduct
    assert "then suggest the next pending item in script order, if any" not in conduct


def test_conduct_suggests_retry_only_when_status_says_it_may_help():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Only suggest a retry when current coverage marks a gap as “retry may help”" in conduct


def test_conduct_explains_automatic_scribe_recording():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "notes, item conclusions, corrections, and proposed findings" in conduct
    assert "automatically after each turn" in conduct
    assert "Never promise that a conclusion will be recorded" in conduct
    assert "cited collected evidence" in conduct
    assert "an explicit auditor declaration" in conduct
    assert "no aplica with a reason" in conduct
    assert "a limitation with a reason" in conduct
    assert "Never present the last three bases as verified facts" in conduct
    assert "quedará anotado por Drystone" not in conduct


def test_conduct_requires_preserving_both_versions_and_clarifying_corrections():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Never silently overwrite a note or resolve a discrepancy" in conduct
    assert "preserve both versions and their sources" in conduct
    assert "ask the auditor which entry to correct if the target is ambiguous" in conduct


def test_conduct_leaves_predefined_findings_for_the_auditor_to_decide():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Predefined findings are proposals; the auditor decides" in conduct


def test_conduct_reserves_finding_edits_for_explicit_confirmed_requests():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Use `finding_edit` only when the auditor asks to edit an accepted finding" in conduct
    assert "before and after" in conduct
    assert "Discard, undo discard, and revalidation are recorded by the scribe" in conduct
    assert "without a dialog" in conduct
    assert (
        "Revalidation requires a current collected citation or an explicit auditor declaration"
        in conduct
    )


def test_conduct_leaves_phase_lifecycle_decisions_to_the_auditor():
    conduct = " ".join(_CONDUCT.read_text(encoding="utf-8").split())

    assert "Use `phase_close` only when the auditor asks to close" in conduct
    assert "the auditor chooses Cerrar or No cerrar in Drystone's single dialog" in conduct
    assert "Use `phase_reopen` only when the auditor asks to reopen" in conduct
    assert "without a dialog and preserves previous closures" in conduct
