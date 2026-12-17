"""Item data blocks are built from the same pages that phase_facts returns."""

import asyncio
import itertools

import pytest

from drystone.ai.safety import CredentialLeakError
from drystone.core.evidence import CollectionStatus
from drystone.mcp import reading
from drystone.mcp.server import build_server
from drystone.phases.loader import get_phase
from drystone.project.store import create_project
from drystone.report import ReportError, item_data_blocks, parse_blocks, render_report
from drystone.report.render import ReportHeader
from tests.facts.test_tables import entry
from tests.mcp.test_reading import (
    call_server_tool,
    evidence_footer,
    identity_role,
    save_full_snapshot,
    unalias,
    untrusted_payload,
    without_long_read_notice,
)
from tests.project.test_project_store import make_project

AUTH = "iam/authorization_details"
SECRET = "AKIAIOSFODNN7EXAMPLE"


# Drystone's own readable table and note blocks: never part of a request, so not replayed.
READABLE_TYPES = ("readable_table", "readable_note")


def read_call(server, name, **kwargs):
    """A tool call with the own-account alias read back as the account id."""
    return unalias(call_server_tool(server, name, **kwargs))


def allow(action, resource="*"):
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def role(name, *actions):
    policy = {"PolicyName": "Inline", "PolicyDocument": {"Statement": [allow(a) for a in actions]}}
    return identity_role(name, RolePolicyList=[policy])


def saved_project(tmp_path, roles=(), *, snapshot=True, language="en", extra=()):
    project = make_project(language=language)
    directory = create_project(project, base=tmp_path)
    if snapshot:
        detail = {
            "UserDetailList": [],
            "GroupDetailList": [],
            "RoleDetailList": list(roles),
            "Policies": [],
        }
        save_full_snapshot(directory, project, [entry(AUTH, "global", detail), *extra])
    return project.slug


def page_text(tmp_path, slug, item_id, page=1, **filters):
    """The page as the model sees it, without the per-call wrapper delimiters."""
    output = without_long_read_notice(
        read_call(
            build_server(slug, base=tmp_path), "phase_facts", item_id=item_id, page=page, **filters
        )
    )
    payload, *footer = evidence_footer(output)
    header, block = payload.split("\n", 1) if output.startswith("Page ") else ("", payload)
    body = untrusted_payload(block)
    return header, "\n".join([body, *footer]) if footer else body


def build(tmp_path, slug, **request):
    return asyncio.run(item_data_blocks(slug, tmp_path, **request))


def data_blocks(blocks):
    return [b for b in blocks if b.type == "item_data"]


def test_table_backed_item_text_equals_the_item_page(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*", "iam:PassRole")])
    blocks = parse_blocks(
        [
            b.model_dump()
            for b in build(tmp_path, slug, items=["5.3"])
            if b.type not in READABLE_TYPES
        ]
    )

    assert [b.type for b in blocks][0] == "title"
    assert "5.3" in blocks[0].text
    pages = data_blocks(blocks)
    assert pages
    header, expected = page_text(tmp_path, slug, "5.3", detail=True)
    assert header.startswith("Page 1 of ")
    assert unalias(pages[0].text) == expected
    assert "operator" in pages[0].text
    assert "[[evidence:" in pages[0].text
    assert "drystone-untrusted" not in "".join(b.text for b in pages)


def page_rows(text):
    """Row lines of an item page: the non-empty lines after the heading, citations excluded."""
    return [line for line in text.split("\n")[1:] if line and not line.startswith("[[")]


def test_every_page_of_a_multi_page_item_is_included_in_order(tmp_path):
    roles = [role(f"role-{n:03d}", f"s3:Get{n}*") for n in range(40)]
    slug = saved_project(tmp_path, roles)
    header, _ = page_text(tmp_path, slug, "5.3", detail=True)
    total = int(header.rsplit(" ", 1)[1])
    assert total > 1
    originals = [
        page_text(tmp_path, slug, "5.3", number, detail=True)[1] for number in range(1, total + 1)
    ]
    everything = [row for text in originals for row in page_rows(text)]
    assert len(everything) > 200

    blocks = build(tmp_path, slug, items=["5.3"])
    pages = data_blocks(blocks)
    counts = [len(page_rows(text)) for text in originals]
    last = next(n for n, done in enumerate(itertools.accumulate(counts), start=1) if done >= 200)

    assert [(b.page, b.pages) for b in pages] == [(n, total) for n in range(1, last + 1)]
    assert [row for b in pages for row in page_rows(b.text)] == everything[:200]
    for block, text in zip(pages[:-1], originals, strict=False):
        assert unalias(block.text) == text
    (limit,) = [b for b in blocks if b.type == "row_limit"]
    assert (limit.shown, limit.total, limit.start) == (200, len(everything), 1)
    document = render_report(blocks, ReportHeader("Demo", "2026-12-11", None, "en"))
    assert f"showing 200 of {len(everything)} rows; the item report has the rest" in document


def test_filters_are_passed_through_to_the_item_page(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*"), role("reviewer", "ec2:Run*")])
    pages = data_blocks(build(tmp_path, slug, items=["5.3"], filters={"identity": "operator"}))
    assert (
        unalias(pages[0].text)
        == page_text(tmp_path, slug, "5.3", identity="operator", detail=True)[1]
    )
    assert "reviewer" not in pages[0].text


def test_item_without_evidence_shows_the_declared_gap(tmp_path):
    slug = saved_project(tmp_path, snapshot=False)
    blocks = build(tmp_path, slug, items=["4.3"])
    pages = data_blocks(blocks)
    assert len(pages) == 1
    assert unalias(pages[0].text) == page_text(tmp_path, slug, "4.3")[1]
    assert "evidence not collected" in pages[0].text


def test_denied_and_failed_collection_is_stated_as_the_page_states_it(tmp_path):
    denied = entry("iam/identity_providers", "global", None, CollectionStatus.access_denied)
    slug = saved_project(tmp_path, extra=[denied])
    pages = data_blocks(build(tmp_path, slug, items=["4.3"]))
    assert unalias(pages[0].text) == page_text(tmp_path, slug, "4.3", detail=True)[1]
    assert "iam/identity_providers | global | access_denied" in pages[0].text


def test_phase_request_gives_one_section_per_item_in_catalog_order(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])
    blocks = build(tmp_path, slug, phase="phase-4")
    items = get_phase("phase-4").items
    titles = [b.text for b in blocks if b.type == "title"]
    assert len(titles) == len(items)
    for title, item in zip(titles, items, strict=True):
        assert title.startswith(item.id)
    # Every section has data, even when the item has no evidence.
    sections = []
    for block in blocks:
        if block.type == "title":
            sections.append([])
        else:
            sections[-1].append(block)
    assert all(data_blocks(section) for section in sections)


def test_selection_keeps_the_requested_order(tmp_path):
    slug = saved_project(tmp_path)
    blocks = build(tmp_path, slug, items=["4.3", "4.1"])
    titles = [b.text for b in blocks if b.type == "title"]
    assert [t.split()[0] for t in titles] == ["4.3", "4.1"]


@pytest.mark.parametrize(
    "request_",
    [
        {"items": ["99.9"]},
        {"items": ["4.3", "nope"]},
        {"items": ["iam/authorization_details"]},
        {"phase": "phase-99"},
        {"items": ["4.3"], "phase": "phase-4"},
        {},
        {"items": []},
        {"items": ["4.3"], "filters": {"page": 2}},
        {"items": ["4.3"], "filters": {"topic": "regions"}},
        {"items": ["4.3"], "filters": {"bogus": "x"}},
    ],
)
def test_unrequestable_input_is_rejected_with_a_clear_error(tmp_path, request_):
    slug = saved_project(tmp_path)
    with pytest.raises(ReportError):
        build(tmp_path, slug, **request_)


def test_secret_in_evidence_never_reaches_the_report(tmp_path):
    slug = saved_project(tmp_path, [role(f"deploy-{SECRET}", "s3:Get*")])
    blocks = build(tmp_path, slug, items=["5.3"])
    html = render_report(
        parse_blocks([b.model_dump() for b in blocks if b.type not in READABLE_TYPES]),
        ReportHeader("Acme", "2026-12-10", None, "en"),
    )
    assert data_blocks(blocks)
    assert SECRET not in html
    assert SECRET not in "".join(b.model_dump_json() for b in blocks)


def test_a_page_withheld_by_the_gate_is_shown_as_withheld_not_omitted(tmp_path, monkeypatch):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")])

    def leak(*args, **kwargs):
        raise CredentialLeakError("synthetic")

    monkeypatch.setattr(reading, "tables_for_point", leak)
    pages = data_blocks(build(tmp_path, slug, items=["5.3"]))
    assert len(pages) == 1
    assert "withheld by the privacy gate" in pages[0].text


def test_item_data_is_escaped_preformatted_and_labelled_in_both_languages(tmp_path):
    slug = saved_project(tmp_path, [role("<b>x</b>", "s3:Get*")], language="es")
    blocks = build(tmp_path, slug, items=["5.3"])
    html = render_report(
        parse_blocks([b.model_dump() for b in blocks if b.type not in READABLE_TYPES]),
        ReportHeader("Acme", "2026-12-10", None, "es"),
    )
    assert "<pre" in html
    assert "<b>x</b>" not in html
    assert "Página 1 de" in html
    en = render_report(
        parse_blocks([b.model_dump() for b in blocks if b.type not in READABLE_TYPES]),
        ReportHeader("Acme", "2026-12-10", None, "en"),
    )
    assert "Page 1 of" in en
