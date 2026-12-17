"""The report_create and report_list tools, through the in-memory MCP client."""

import asyncio
import concurrent.futures
import json
from datetime import timedelta
from html import escape

import pytest
from mcp.client._memory import InMemoryTransport
from mcp.client.client import Client

from drystone.logbook.store import append
from drystone.mcp.i18n import engine_text
from drystone.mcp.scribe.context import current_snapshot_citations
from drystone.mcp.server import build_server
from drystone.project.store import load_project, project_dir
from drystone.report import ReportError, item_data_blocks
from drystone.report.service import scope_highlights
from tests.facts.test_tables import entry
from tests.logbook.test_finding_lifecycle import acceptance, proposal
from tests.mcp.test_phase_four_detail_mode import _phase_four
from tests.mcp.test_reading import NOW, call_server_tool, save_full_snapshot
from tests.report.test_report_data import AUTH, role, saved_project

SCOPE_ARGUMENTS = (
    "items",
    "phase",
    "phases",
    "all_phases",
    "filters",
    "include_findings",
    "include_proposals",
    "include_unconfirmed",
)


def _run(coro):
    """Run a coroutine to its end, also from a test that already runs an event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def highlight_ids(tmp_path, slug, arguments=None):
    """The ids report_highlights gives for the scope of these report arguments."""
    scope = {key: value for key, value in (arguments or {}).items() if key in SCOPE_ARGUMENTS}
    try:
        found = _run(scope_highlights(slug, tmp_path, **scope))
    except ReportError:
        return []  # a bad scope is refused by the tool itself
    return [highlight.id for highlight in found]


def executive(tmp_path, slug, text="Synthetic summary of the report.", arguments=None):
    """The executive summary the scope allows: its four parts, and one finding on the first
    highlight when the scope has one."""
    ids = highlight_ids(tmp_path, slug, arguments)
    block = {
        "type": "executive_summary",
        "assessment": "Synthetic assessment of the data.",
        "closing": "Synthetic closing of the data.",
    }
    if ids:
        block["findings"] = [{"highlights": [ids[0]], "text": text}]
        block["recommendations"] = "Synthetic recommendations for the data."
    return {"block": block}


def with_summary(tmp_path, slug, arguments):
    """The executive summary every report starts with, unless the test gives its own."""
    blocks = list(arguments.get("free_blocks") or ())
    if not any((entry.get("block") or {}).get("type") == "executive_summary" for entry in blocks):
        blocks.insert(0, executive(tmp_path, slug, arguments=arguments))
    return {**arguments, "free_blocks": blocks}


def create(tmp_path, slug, **arguments):
    arguments = with_summary(tmp_path, slug, arguments)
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

    request = with_summary(root, slug, {"title": "x", "items": ["5.3"], "html": "<b>x</b>"})

    async def call():
        async with Client(InMemoryTransport(server)) as client:
            return await client.call_tool("report_create", request)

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
        "report_highlights",
        "report_list",
    }


def test_scope_needs_items_or_a_phase(audit):
    _, slug, root = audit
    out = create(root, slug, title="Nothing")
    assert "either" in out or "not both" in out


def test_item_pages_are_full_item_data_identical_to_the_page_with_one_sources_line(audit):
    language, slug, root = audit
    create(root, slug, title="IAM review", items=["5.3"])
    (file,) = reports(root, slug).glob("*.html")
    html = file.read_text(encoding="utf-8")
    pages = [
        block
        for block in asyncio.run(item_data_blocks(slug, root, items=["5.3"]))
        if block.type == "item_data"
    ]
    full, sources = (
        ("Full item data", "Sources") if language == "en" else ("Datos completos", "Fuentes")
    )

    assert pages
    assert html.count('<details class="full-data">') == 1
    assert f'<details class="full-data"><summary>{full}</summary>' in html
    for page in pages:
        # The document masks account ids as a whole, so the expected text is masked the same way.
        masked = page.text.replace("123456789012", "<ACCOUNT_1>")
        assert escape(masked, quote=True) in html
    assert f'<p class="sources">{sources}: iam/authorization_details</p>' in html
    closed = html.index("</details>", html.index('class="full-data"'))
    assert closed < html.index('<p class="sources">')


def test_report_create_puts_a_readable_table_above_full_item_data(tmp_path):
    project, _ = _phase_four(tmp_path, "en")
    create(tmp_path, project.slug, title="IAM review", items=["4.2"])
    (file,) = reports(tmp_path, project.slug).glob("*.html")
    html = file.read_text(encoding="utf-8")
    table = html.index('<figure class="table readable">')
    assert "<figcaption>Identity inventory</figcaption>" in html
    assert '<th scope="col">MFA</th>' in html
    assert table < html.index('<details class="full-data">')
    assert "<td>No</td>" in html[table:]
    assert "true" not in html[table : html.index("</figure>", table)]
    assert "No readable table for this item" not in html


def test_report_create_labels_the_readable_table_in_spanish(tmp_path):
    project, _ = _phase_four(tmp_path, "es")
    create(tmp_path, project.slug, title="Revisión IAM", items=["4.2"])
    (file,) = reports(tmp_path, project.slug).glob("*.html")
    html = file.read_text(encoding="utf-8")
    assert "<figcaption>Inventario de identidades</figcaption>" in html
    assert '<th scope="col">Usuario</th>' in html
    assert '<th scope="col">MFA</th>' in html
    assert "<td>No</td>" in html
    assert html.index('<figure class="table readable">') < html.index('<details class="full-data">')


def test_report_create_gives_a_note_when_nothing_tabulates(audit):
    language, slug, root = audit
    create(root, slug, title="Status", items=["1.3"])
    (file,) = reports(root, slug).glob("*.html")
    html = file.read_text(encoding="utf-8")
    assert 'class="table readable"' not in html
    assert f'<p class="note">{escape(engine_text("report.readable_note", language))}</p>' in html


@pytest.fixture
def opener_fails(monkeypatch):
    from drystone.report import store

    monkeypatch.setattr(store, "launch", lambda path: False)


def test_created_report_is_opened_once_and_the_result_stays_a_summary(monkeypatch, audit, launches):
    monkeypatch.delenv("DRYSTONE_NO_REPORT_OPEN", raising=False)
    _, slug, root = audit
    out = create(root, slug, title="IAM review", items=["5.3"], comments=[comment(root, slug)])
    (file,) = reports(root, slug).glob("*.html")
    assert launches == [file]
    assert file.name in out
    assert str(root) not in out


def test_disabled_opening_creates_the_report_without_opening_it(monkeypatch, audit, launches):
    _, slug, root = audit
    monkeypatch.setenv("DRYSTONE_NO_REPORT_OPEN", "1")
    out = create(root, slug, title="IAM review", items=["5.3"], comments=[comment(root, slug)])
    assert len(list(reports(root, slug).glob("*.html"))) == 1
    assert next(reports(root, slug).glob("*.html")).name in out
    assert launches == []


def test_failed_opening_never_fails_the_report(audit, opener_fails):
    _, slug, root = audit
    out = create(root, slug, title="IAM review", items=["5.3"], comments=[comment(root, slug)])
    assert len(list(reports(root, slug).glob("*.html"))) == 1
    assert "Report not created" not in out and "no creado" not in out


def test_result_tells_the_auditor_how_to_reopen_without_a_path(monkeypatch, audit, launches):
    monkeypatch.delenv("DRYSTONE_NO_REPORT_OPEN", raising=False)
    language, slug, root = audit
    out = create(root, slug, title="IAM review", items=["5.3"], comments=[comment(root, slug)])
    if language == "es":
        assert "Abrir último informe" in out
    else:
        assert "Open last report" in out
    assert f"drystone project reports {slug} --latest" in out
    assert "file:" not in out
    assert str(root) not in out
    assert "/" not in out.split("drystone project reports", 1)[0].split("\n")[-1]


def test_description_sends_the_auditor_to_the_panel_not_a_path(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])
    server = build_server(slug, base=tmp_path)

    async def descriptions():
        async with Client(InMemoryTransport(server)) as client:
            return {tool.name: tool.description for tool in (await client.list_tools()).tools}

    description = asyncio.run(descriptions())["report_create"]
    assert "Open last report" in description
    assert "drystone project reports <project> --latest" in description
    assert "never" in description.lower() and "file path" in description


def test_executive_summary_asks_for_what_the_data_shows_not_for_sources(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])
    server = build_server(slug, base=tmp_path)

    async def listed():
        async with Client(InMemoryTransport(server)) as client:
            return {tool.name: tool for tool in (await client.list_tools()).tools}

    tool = asyncio.run(listed())["report_create"]
    description = " ".join(tool.description.split())
    schema = json.dumps(tool.input_schema)
    assert "what the data shows" in description
    assert "worded as a general category of what the highlights show" in description
    assert "with no names, counts or days" in description
    assert "Drystone adds" not in description
    assert "Never write which sources, saved evidence or snapshot were used" in description
    assert "that nothing was collected: that belongs in a limits block" in description
    assert "at most 400 characters" in description and "140 characters" in description
    assert "report_highlights states" in schema


def test_result_says_opened_only_when_opening_is_enabled(monkeypatch, audit, launches):
    monkeypatch.delenv("DRYSTONE_NO_REPORT_OPEN", raising=False)
    language, slug, root = audit
    out = create(root, slug, title="IAM review", items=["5.3"], comments=[comment(root, slug)])
    assert ("en" == language and "opens it in the browser" in out) or (
        "es" == language and "lo abre en el navegador" in out
    )


def test_result_only_says_how_to_open_when_opening_is_disabled(monkeypatch, audit, launches):
    monkeypatch.setenv("DRYSTONE_NO_REPORT_OPEN", "1")
    language, slug, root = audit
    out = create(root, slug, title="IAM review", items=["5.3"], comments=[comment(root, slug)])
    assert "opens it in the browser" not in out and "lo abre en el navegador" not in out
    assert "Open last report" in out if language == "en" else "Abrir último informe" in out
    assert f"drystone project reports {slug} --latest" in out
    assert launches == []


def _without_files(root, slug):
    return not reports(root, slug).exists() or not list(reports(root, slug).iterdir())


def _filter_note(language):
    return "sin filtros" if language == "es" else "without filters"


def test_filters_on_an_item_that_does_not_take_them_are_refused_and_nothing_is_written(audit):
    language, slug, root = audit
    out = create(root, slug, title="Filtered", items=["4.2"], filters={"identity_kind": "user"})
    assert "4.2" in out
    assert _filter_note(language) in out
    assert _without_files(root, slug)


def test_refusal_names_only_the_items_that_do_not_take_the_filter(audit):
    language, slug, root = audit
    out = create(root, slug, title="Mixed", items=["4.2", "5.1"], filters={"identity_kind": "user"})
    assert ": 4.2." in out
    assert _filter_note(language) in out
    assert _without_files(root, slug)


def test_item_filter_on_a_permission_item_is_accepted(audit):
    _, slug, root = audit
    create(root, slug, title="Admins", items=["5.1"], filters={"identity_kind": "user"})
    assert len(list(reports(root, slug).glob("*.html"))) == 1


def test_administrative_only_is_refused_on_items_other_than_5_1(audit):
    language, slug, root = audit
    out = create(root, slug, title="Admin", items=["5.3"], filters={"administrative_only": True})
    assert "5.3" in out
    assert _without_files(root, slug)


def test_phase_scope_is_refused_when_no_item_takes_the_filter(audit):
    language, slug, root = audit
    out = create(
        root,
        slug,
        title="Phase 4",
        phase="phase-4",
        detail="full",
        filters={"identity_kind": "user"},
    )
    assert _filter_note(language) in out
    assert _without_files(root, slug)


def test_phase_scope_is_accepted_when_some_item_takes_the_filter(audit):
    _, slug, root = audit
    create(
        root,
        slug,
        title="Phase 5",
        phase="phase-5",
        detail="full",
        filters={"identity_kind": "user"},
    )
    assert len(list(reports(root, slug).glob("*.html"))) == 1
