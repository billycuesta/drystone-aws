"""The report_create and report_list tools, through the in-memory MCP client."""

import asyncio
import json
from datetime import timedelta

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.logbook.store import append
from drystone.mcp.scribe.context import current_snapshot_citations
from drystone.mcp.server import build_server
from drystone.project.store import load_project, project_dir
from tests.facts.test_tables import entry
from tests.logbook.test_finding_lifecycle import acceptance, proposal
from tests.mcp.test_reading import NOW, call_server_tool, save_full_snapshot
from tests.report.test_report_data import AUTH, role, saved_project


def create(tmp_path, slug, **arguments):
    return call_server_tool(build_server(slug, base=tmp_path), "report_create", **arguments)


def listing(tmp_path, slug):
    return call_server_tool(build_server(slug, base=tmp_path), "report_list")


def reports(tmp_path, slug):
    return project_dir(slug, base=tmp_path) / "reports"


def token(tmp_path, slug):
    return sorted(current_snapshot_citations(project_dir(slug, base=tmp_path)))[0]


@pytest.fixture(params=["en", "es"])
def audit(request, tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")], language=request.param)
    return request.param, slug, tmp_path


def comment(tmp_path, slug, item="5.3", text="The operator role reads buckets."):
    return {"item": item, "text": text, "citations": [token(tmp_path, slug)]}


def test_tools_list_has_both_report_tools(tmp_path):
    slug = saved_project(tmp_path)
    server = build_server(slug, base=tmp_path)

    async def names():
        async with Client(InMemoryTransport(server)) as client:
            return {tool.name for tool in (await client.list_tools()).tools}

    assert {"report_create", "report_list"} <= asyncio.run(names())


def test_create_for_one_item_returns_only_a_summary(audit):
    language, slug, root = audit
    out = create(root, slug, title="IAM review", items=["5.3"], comments=[comment(root, slug)])
    files = sorted(reports(root, slug).glob("*.html"))
    assert len(files) == 1
    html = files[0].read_text(encoding="utf-8")
    assert "operator" in html
    assert files[0].name in out
    assert "operator" not in out
    assert "<" not in out
    assert str(root) not in out
    assert len(out.splitlines()) < 15
    sidecar = json.loads(files[0].with_suffix(".json").read_text(encoding="utf-8"))
    assert sidecar["scope"]["items"] == ["5.3"]
    assert sidecar["snapshot_id"] == "<ACCOUNT_1>-" + token(root, slug).split("-")[1].split("/")[0]
    assert {"flags", "created_at", "content_hash"} <= set(sidecar)
    assert "item_comment" not in json.dumps(sidecar)


def test_create_for_a_phase_has_one_section_per_item(audit):
    _, slug, root = audit
    out = create(root, slug, title="Phase 4", phase="phase-4", detail="full")
    (file,) = reports(root, slug).glob("*.html")
    html = file.read_text(encoding="utf-8")
    assert html.count("<details") >= 2
    assert "<" not in out


def test_creating_twice_never_overwrites(audit):
    _, slug, root = audit
    create(root, slug, title="Same", items=["5.3"])
    first = {p.name: p.read_bytes() for p in reports(root, slug).iterdir()}
    create(root, slug, title="Same", items=["5.3"])
    after = {p.name: p.read_bytes() for p in reports(root, slug).iterdir()}
    assert len(after) == 2 * len(first)
    assert all(after[name] == data for name, data in first.items())


def test_invented_citation_is_rejected_and_nothing_is_written(audit):
    _, slug, root = audit
    snapshot = token(root, slug).removeprefix("[[evidence:").split("/", 1)[0]
    fake = f"[[evidence:{snapshot}/ec2/invented@global]]"
    bad = {"item": "5.3", "text": "It is fine.", "citations": [fake]}
    out = create(root, slug, title="Bad", items=["5.3"], comments=[bad])
    assert "invented" in out
    assert not reports(root, slug).exists() or not list(reports(root, slug).iterdir())


def test_comment_for_an_item_outside_the_scope_is_rejected(audit):
    _, slug, root = audit
    out = create(root, slug, title="Bad", items=["5.3"], comments=[comment(root, slug, "5.4")])
    assert "5.4" in out
    assert not reports(root, slug).exists() or not list(reports(root, slug).iterdir())


@pytest.mark.parametrize("forbidden", ["item_data", "title", "table", "findings", "item_comment"])
def test_free_blocks_are_limited_to_the_agent_set(audit, forbidden):
    _, slug, root = audit
    block = {"type": forbidden, "text": "x"}
    out = create(root, slug, title="Bad", items=["5.3"], free_blocks=[{"block": block}])
    assert "not allowed" in out
    assert not reports(root, slug).exists() or not list(reports(root, slug).iterdir())


def test_raw_html_or_unknown_arguments_are_not_accepted(audit):
    _, slug, root = audit
    server = build_server(slug, base=root)

    async def call():
        async with Client(InMemoryTransport(server)) as client:
            return await client.call_tool(
                "report_create", {"title": "x", "items": ["5.3"], "html": "<b>x</b>"}
            )

    asyncio.run(call())
    (file,) = reports(root, slug).glob("*.html")
    assert "<b>x</b>" not in file.read_text(encoding="utf-8")


def test_free_blocks_are_rendered_and_a_paragraph_cannot_hold_html(audit):
    _, slug, root = audit
    free = [
        {"block": {"type": "paragraph", "text": "Scope note <b>bold</b>"}},
        {"item": "5.3", "block": {"type": "limits", "items": ["No console data"]}},
    ]
    create(root, slug, title="Free", items=["5.3"], free_blocks=free)
    (file,) = reports(root, slug).glob("*.html")
    html = file.read_text(encoding="utf-8")
    assert "<b>bold</b>" not in html
    assert "No console data" in html


def test_missing_comment_warns_in_the_project_language(audit):
    language, slug, root = audit
    out = create(root, slug, title="No comment", items=["5.3"])
    assert list(reports(root, slug).glob("*.html"))
    expected = "has no agent comment" if language == "en" else "no tiene comentario del agente"
    assert expected in out
    assert "5.3" in out


def test_foreign_number_warning_is_localized(audit):
    language, slug, root = audit
    text = "The operator role has 987654 buckets."
    out = create(root, slug, title="N", items=["5.3"], comments=[comment(root, slug, text=text)])
    assert "987654" in out
    expected = "not found in the item data" if language == "en" else "no figura en los datos"
    assert expected in out


def accept_finding(root, slug, title="Open role"):
    directory = project_dir(slug, base=root)
    snapshot = token(root, slug).removeprefix("[[evidence:").split("/", 1)[0]
    cite = [{"snapshot": snapshot, "key": AUTH, "region": "global"}]
    created = append(
        directory, proposal(title=title, item_id="5.3", severity="high", phase_id="phase-5")
    )
    append(
        directory,
        acceptance(
            created.finding_id,
            title=title,
            severity="high",
            item_id="5.3",
            citations=cite,
            phase_id="phase-5",
        ),
    )


def test_findings_are_included_by_default_and_can_be_left_out(audit):
    _, slug, root = audit
    accept_finding(root, slug)
    create(root, slug, title="With", items=["5.3"])
    create(root, slug, title="Without", items=["5.3"], include_findings=False)
    with_, without = sorted(reports(root, slug).glob("*.html"), key=lambda p: p.name)
    texts = {p.name: p.read_text(encoding="utf-8") for p in (with_, without)}
    assert sum("Open role" in text for text in texts.values()) == 1


def test_unchanged_report_is_current(audit):
    language, slug, root = audit
    create(root, slug, title="Stable", items=["5.3"])
    out = listing(root, slug)
    assert "current" in out or "vigente" in out
    assert "outdated" not in out and "desactualizado" not in out
    assert "5.3" in out


def test_logbook_change_makes_the_report_outdated(audit):
    _, slug, root = audit
    create(root, slug, title="Soon stale", items=["5.3"])
    accept_finding(root, slug)
    out = listing(root, slug)
    assert "outdated" in out or "desactualizado" in out


def test_new_snapshot_makes_the_report_outdated(audit):
    _, slug, root = audit
    create(root, slug, title="Soon stale", items=["5.3"])
    project = load_project(slug, base=root)
    detail = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [role("other", "iam:*")],
        "Policies": [],
    }
    save_full_snapshot(
        project_dir(slug, base=root),
        project,
        [
            entry(AUTH, "global", detail).model_copy(
                update={"collected_at": NOW + timedelta(hours=1)}
            )
        ],
        started_at=NOW + timedelta(hours=1),
    )
    out = listing(root, slug)
    assert "outdated" in out or "desactualizado" in out


def test_deleted_or_corrupt_sidecar_is_unknown_never_current(audit):
    _, slug, root = audit
    create(root, slug, title="One", items=["5.3"])
    create(root, slug, title="Two", items=["5.3"])
    one, two = sorted(reports(root, slug).glob("*.json"))
    one.unlink()
    two.write_text("{not json", encoding="utf-8")
    out = listing(root, slug)
    assert out.count("unknown") + out.count("desconocido") == 2
    assert "current" not in out and "vigente" not in out


def test_listing_modifies_nothing(audit):
    _, slug, root = audit
    create(root, slug, title="Keep", items=["5.3"])
    before = {p.name: p.read_bytes() for p in reports(root, slug).iterdir()}
    listing(root, slug)
    after = {p.name: p.read_bytes() for p in reports(root, slug).iterdir()}
    assert before == after


def test_list_without_reports_says_so(audit):
    _, slug, root = audit
    out = listing(root, slug)
    assert "no reports" in out.lower() or "no hay informes" in out.lower()


def test_no_edit_or_delete_tool_exists(tmp_path):
    slug = saved_project(tmp_path)
    server = build_server(slug, base=tmp_path)

    async def names():
        async with Client(InMemoryTransport(server)) as client:
            return {tool.name for tool in (await client.list_tools()).tools}

    assert not {n for n in asyncio.run(names()) if n.startswith("report_")} - {
        "report_create",
        "report_list",
    }


def test_scope_needs_items_or_a_phase(audit):
    _, slug, root = audit
    out = create(root, slug, title="Nothing")
    assert "either" in out or "not both" in out
