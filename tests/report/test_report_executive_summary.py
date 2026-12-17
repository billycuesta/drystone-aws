"""The executive summary: required, four parts in order, grounded in highlights."""

import asyncio
import json
from pathlib import Path

import pytest

from drystone.logbook.store import append
from drystone.mcp.scribe.context import current_snapshot_citations
from drystone.mcp.server import build_server
from drystone.project.store import project_dir
from drystone.report.service import create_report, scope_highlights
from tests.logbook.test_finding_lifecycle import proposal
from tests.mcp.test_reading import call_server_tool
from tests.mcp.test_report_tool_schema import report_create_description
from tests.report.test_report_data import saved_project
from tests.report.test_report_highlights import threshold_project

SCOPE = ["4.6", "4.7"]
ASSESSMENT = "Synthetic assessment of the data."
CLOSING = "Synthetic closing of the data."
RECOMMENDATIONS = "Synthetic recommendations for the data."


def highlight_ids(tmp_path, slug):
    found = asyncio.run(scope_highlights(slug, tmp_path, items=SCOPE))
    return [highlight.id for highlight in found]


def finding(*highlights, text="Synthetic finding."):
    return {"highlights": list(highlights), "text": text}


def summary(
    *findings,
    assessment=ASSESSMENT,
    recommendations=RECOMMENDATIONS,
    closing=CLOSING,
):
    block = {"type": "executive_summary", "assessment": assessment, "closing": closing}
    if findings:
        block["findings"] = list(findings)
    if recommendations is not None and findings:
        block["recommendations"] = recommendations
    return {"block": block}


def call(tmp_path, slug, **arguments):
    arguments.setdefault("title", "Review")
    arguments.setdefault("items", SCOPE)
    return call_server_tool(build_server(slug, base=tmp_path), "report_create", **arguments)


def reports(tmp_path, slug):
    return list((project_dir(slug, base=tmp_path) / "reports").glob("*.html"))


def test_a_report_without_an_executive_summary_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)

    out = call(tmp_path, slug)

    assert "executive summary" in out
    assert reports(tmp_path, slug) == []


def test_more_than_six_findings_are_rejected(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(*[finding(first)] * 7)])

    assert "more than 6 findings" in out
    assert reports(tmp_path, slug) == []


def test_up_to_six_findings_with_their_parts_are_accepted(tmp_path):
    slug = threshold_project(tmp_path)
    ids = highlight_ids(tmp_path, slug)
    assert len(ids) >= 2
    findings = [finding(highlight, text=("Synthetic text. " * 9)[:120]) for highlight in ids[:6]]

    out = call(tmp_path, slug, free_blocks=[summary(*findings)])

    assert "reports/" in out
    assert len(reports(tmp_path, slug)) == 1


@pytest.mark.parametrize(
    ("part", "limit"),
    [("assessment", 400), ("recommendations", 400), ("closing", 300), ("finding", 140)],
)
def test_a_part_longer_than_its_limit_is_rejected(tmp_path, part, limit):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]
    too_long = ("Synthetic text. " * 40)[: limit + 1]
    if part == "finding":
        block = summary(finding(first, text=too_long))
    elif part == "assessment":
        block = summary(finding(first), assessment=too_long)
    elif part == "recommendations":
        block = summary(finding(first), recommendations=too_long)
    else:
        block = summary(finding(first), closing=too_long)

    out = call(tmp_path, slug, free_blocks=[block])

    assert f"{part} is longer than {limit} characters" in out
    assert reports(tmp_path, slug) == []


def test_a_finding_without_a_highlight_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)

    out = call(tmp_path, slug, free_blocks=[summary({"text": "Synthetic finding."})])

    assert "invalid report block" in out
    assert "at least one highlight id" in out
    assert reports(tmp_path, slug) == []


def test_a_finding_that_cites_instead_of_naming_a_highlight_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)

    out = call(
        tmp_path,
        slug,
        free_blocks=[summary({"text": "Synthetic finding.", "citations": ["x/y@global"]})],
    )

    assert "invalid report block" in out
    assert reports(tmp_path, slug) == []


def test_a_finding_naming_an_unknown_highlight_is_rejected_with_the_allowed_ids(tmp_path):
    slug = threshold_project(tmp_path)
    allowed = highlight_ids(tmp_path, slug)

    out = call(tmp_path, slug, free_blocks=[summary(finding("9.9-9"))])

    assert "unknown highlight id 9.9-9" in out
    assert allowed[0] in out
    assert reports(tmp_path, slug) == []


def test_a_highlight_named_twice_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(finding(first), finding(first, text="Again."))])

    assert f"highlight {first} is used more than once" in out
    assert reports(tmp_path, slug) == []


def test_a_summary_missing_its_recommendations_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(finding(first), recommendations=None)])

    assert "needs its recommendations part" in out
    assert reports(tmp_path, slug) == []


def test_two_summaries_are_rejected(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(finding(first)), summary(finding(first))])

    assert "one executive summary" in out
    assert reports(tmp_path, slug) == []


def test_a_summary_with_an_item_or_a_phase_is_rejected(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]
    block = summary(finding(first))

    out = call(tmp_path, slug, free_blocks=[{**block, "item": "4.6"}])

    assert "takes no item" in out
    assert reports(tmp_path, slug) == []


@pytest.mark.parametrize(
    ("language", "wording", "named", "scope"),
    [
        ("en", "This scope is high risk.", "High", "Moderate"),
        ("es", "Es de alto riesgo.", "Alto", "Moderado"),
    ],
)
def test_a_part_naming_another_risk_level_than_the_scope_is_rejected(
    tmp_path, language, wording, named, scope
):
    slug = threshold_project(tmp_path, language)
    first = highlight_ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(finding(first, text=wording))])

    assert named in out and scope in out
    assert reports(tmp_path, slug) == []


def test_a_part_naming_the_scope_risk_level_is_accepted(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]

    out = call(tmp_path, slug, free_blocks=[summary(finding(first), assessment="Moderate risk.")])

    assert "reports/" in out
    assert len(reports(tmp_path, slug)) == 1


def test_the_four_parts_render_in_order_with_the_risk_pill_before_the_closing(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]
    text = '<script>alert("x")</script> Synthetic finding.'

    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="Review",
            items=SCOPE,
            free_blocks=[summary(finding(first, text=text))],
        )
    )

    html = (project_dir(slug, base=tmp_path) / created.name).read_text(encoding="utf-8")
    order = [ASSESSMENT, "Among the main findings:", "Synthetic finding.", RECOMMENDATIONS]
    order += ["Risk level: Moderate", CLOSING, '<nav class="index"']
    positions = [html.index(part) for part in order]
    assert positions == sorted(positions)
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert" in html


def test_the_sidecar_keeps_the_highlight_ids_of_each_finding(tmp_path):
    slug = threshold_project(tmp_path)
    ids = highlight_ids(tmp_path, slug)
    assert len(ids) >= 2

    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="Review",
            items=SCOPE,
            free_blocks=[summary(finding(ids[0]), finding(ids[1]))],
        )
    )

    sidecar = json.loads(
        (project_dir(slug, base=tmp_path) / Path(created.name).with_suffix(".json")).read_text(
            "utf-8"
        )
    )
    assert sidecar["summary"] == {"risk": "moderate", "findings": [[ids[0]], [ids[1]]]}


def test_the_tool_description_states_the_parts_and_that_the_summary_is_required(tmp_path):
    description = report_create_description(tmp_path).description

    assert '{"type": "executive_summary", "assessment"' in description
    assert "needs one executive summary" in description
    assert "one to six main findings" in description
    assert "report_highlights" in description


def test_a_summary_for_a_scope_without_highlights_has_only_an_assessment_and_a_closing(tmp_path):
    slug = saved_project(tmp_path, [])

    out = call(tmp_path, slug, items=["5.3"], free_blocks=[summary(finding("5.3-1"))])

    assert "has only an assessment and a closing" in out
    assert reports(tmp_path, slug) == []


def test_without_highlights_the_fixed_sentence_and_the_low_level_are_shown(tmp_path):
    slug = saved_project(tmp_path, [])

    created = asyncio.run(
        create_report(slug, tmp_path, title="Review", items=["5.3"], free_blocks=[summary()])
    )

    html = (project_dir(slug, base=tmp_path) / created.name).read_text(encoding="utf-8")
    assert "No notable findings were detected." in html
    assert "Risk level: Low" in html
    assert html.index(ASSESSMENT) < html.index("Risk level: Low") < html.index(CLOSING)


def test_a_phase_summary_takes_the_executive_summary_in_place_of_the_conclusion(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]
    general = {"block": {"type": "paragraph", "text": "Loose conclusion."}}

    out = call(
        tmp_path,
        slug,
        phases=["phase-4"],
        items=None,
        free_blocks=[summary(finding(first)), general],
    )

    assert "replaces the general conclusion" in out
    assert reports(tmp_path, slug) == []


def test_a_phase_summary_shows_the_executive_summary_before_the_phases(tmp_path):
    slug = threshold_project(tmp_path)
    first = highlight_ids(tmp_path, slug)[0]
    phase_note = {"phase": "phase-4", "block": {"type": "paragraph", "text": "Phase note."}}

    created = asyncio.run(
        create_report(
            slug,
            tmp_path,
            title="Phases",
            phases=["phase-4", "phase-7"],
            free_blocks=[summary(finding(first, text="Summary finding.")), phase_note],
        )
    )

    html = (project_dir(slug, base=tmp_path) / created.name).read_text(encoding="utf-8")
    assert html.index("Summary finding.") < html.index('<nav class="index"')
    assert html.index("Phase note.") > html.index('<nav class="index"')


def proposal_project(tmp_path, language, severity="medium", title="Synthetic proposal"):
    slug = threshold_project(tmp_path, language=language)
    append(
        project_dir(slug, base=tmp_path), proposal(title=title, item_id="4.6", severity=severity)
    )
    return slug


def scope_highlights_with_proposals(tmp_path, slug):
    return asyncio.run(scope_highlights(slug, tmp_path, items=SCOPE, include_proposals=True))


@pytest.mark.parametrize("language", ["en", "es"])
def test_a_medium_proposal_must_be_named_by_a_main_finding(tmp_path, language):
    slug = proposal_project(tmp_path, language)
    found = scope_highlights_with_proposals(tmp_path, slug)
    proposed = [h.id for h in found if h.proposal]
    assert len(proposed) == 1
    first_item = [h.id for h in found if not h.proposal][0]

    out = call(tmp_path, slug, include_proposals=True, free_blocks=[summary(finding(first_item))])

    assert proposed[0] in out
    assert reports(tmp_path, slug) == []

    out = call(
        tmp_path,
        slug,
        include_proposals=True,
        free_blocks=[summary(finding(first_item), finding(proposed[0]))],
    )

    assert "reports/" in out
    assert len(reports(tmp_path, slug)) == 1


def test_a_low_proposal_need_not_be_named_by_a_main_finding(tmp_path):
    slug = proposal_project(tmp_path, "en", severity="low")
    found = scope_highlights_with_proposals(tmp_path, slug)
    first_item = [h.id for h in found if not h.proposal][0]

    out = call(tmp_path, slug, include_proposals=True, free_blocks=[summary(finding(first_item))])

    assert "reports/" in out
    assert len(reports(tmp_path, slug)) == 1


@pytest.mark.parametrize("language", ["en", "es"])
def test_a_figure_stated_by_a_highlight_raises_no_warning(tmp_path, language):
    slug = proposal_project(tmp_path, language, title="Synthetic proposal 4242")
    found = scope_highlights_with_proposals(tmp_path, slug)
    proposed = [h.id for h in found if h.proposal]
    token = sorted(current_snapshot_citations(project_dir(slug, base=tmp_path)))[0]
    comment = {"item": "4.6", "text": "Synthetic comment of 4242 records.", "citations": [token]}

    out = call(
        tmp_path,
        slug,
        include_proposals=True,
        comments=[comment],
        free_blocks=[summary(finding(proposed[0], text="Synthetic finding of 4242 records."))],
    )

    assert "reports/" in out
    assert "4242" not in out


def test_a_figure_absent_from_the_data_and_the_highlights_still_warns(tmp_path):
    slug = proposal_project(tmp_path, "en", title="Synthetic proposal 4242")
    found = scope_highlights_with_proposals(tmp_path, slug)
    proposed = [h.id for h in found if h.proposal]

    out = call(
        tmp_path,
        slug,
        include_proposals=True,
        free_blocks=[summary(finding(proposed[0], text="Synthetic finding of 987654 records."))],
    )

    assert "987654" in out
    assert "reports/" in out
