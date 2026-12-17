"""Agent comments: citations must resolve, figures stay with the data, gaps only warn."""

import asyncio

import pytest

from drystone.logbook.store import append
from drystone.mcp.scribe.context import current_snapshot_citations
from drystone.project.store import project_dir
from drystone.report import (
    ReportError,
    item_data_blocks,
    missing_comment_warnings,
    parse_blocks,
    validate_comments,
)
from tests.report.test_report_data import role, saved_project

# Drystone's own readable table and note blocks: never part of a request, so not replayed.
READABLE_TYPES = ("readable_table", "readable_note")


def lead_id(tmp_path, slug):
    entry = append(
        project_dir(slug, base=tmp_path),
        {
            "type": "lead",
            "text": "Look at trust",
            "origin": "auditor",
            "confirmed_by_auditor": True,
        },
    )
    return entry.id


@pytest.fixture
def audit(tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*", "iam:PassRole")])
    token = sorted(current_snapshot_citations(project_dir(slug, base=tmp_path)))[0]
    data = asyncio.run(item_data_blocks(slug, tmp_path, items=["5.3"]))
    return slug, token, [b.model_dump() for b in data if b.type not in READABLE_TYPES]


def comment(text="The operator role can pass roles.", *citations):
    return {"type": "item_comment", "text": text, "citations": list(citations)}


def check(tmp_path, slug, data, *extra):
    blocks = parse_blocks([*data, *extra])
    return validate_comments(blocks, slug, tmp_path)


def test_valid_comment_with_current_evidence_passes_without_warnings(tmp_path, audit):
    slug, token, data = audit
    assert check(tmp_path, slug, data, comment(None or "Operator can pass roles.", token)) == ()


def test_bare_reference_without_wrapper_also_resolves(tmp_path, audit):
    slug, token, data = audit
    bare = token.removeprefix("[[evidence:").removesuffix("]]")
    assert check(tmp_path, slug, data, comment("Operator can pass roles.", bare)) == ()


def test_logbook_entry_id_resolves(tmp_path, audit):
    slug, _, data = audit
    cite = lead_id(tmp_path, slug)
    assert check(tmp_path, slug, data, comment("Operator can pass roles.", cite)) == ()


def test_invented_evidence_key_is_rejected_naming_it(tmp_path, audit):
    slug, token, data = audit
    snapshot = token.removeprefix("[[evidence:").split("/", 1)[0]
    fake = f"[[evidence:{snapshot}/ec2/invented@global]]"
    with pytest.raises(ReportError, match="invented"):
        check(tmp_path, slug, data, comment("Operator can pass roles.", token, fake))


def test_invented_snapshot_is_rejected(tmp_path, audit):
    slug, _, data = audit
    with pytest.raises(ReportError, match="no-such-snapshot"):
        check(
            tmp_path,
            slug,
            data,
            comment("Operator.", "[[evidence:no-such-snapshot/iam/authorization_details@global]]"),
        )


def test_invented_logbook_id_is_rejected_naming_it(tmp_path, audit):
    slug, _, data = audit
    fake = "f" * 32
    with pytest.raises(ReportError, match=fake):
        check(tmp_path, slug, data, comment("Operator.", fake))


def test_free_text_citation_is_rejected(tmp_path, audit):
    slug, _, data = audit
    with pytest.raises(ReportError, match="see the console"):
        check(tmp_path, slug, data, comment("Operator.", "see the console"))


def test_comment_without_citations_is_rejected(tmp_path, audit):
    slug, _, data = audit
    with pytest.raises(ReportError, match="cite"):
        check(tmp_path, slug, data, comment("Operator can pass roles."))


def test_status_counts_of_the_report_are_accepted(tmp_path, audit):
    slug, token, data = audit
    counters = {
        "type": "counters",
        "items": [
            {"key": "findings", "count": 4321},
            {"key": "evidence_not_collected", "count": 77},
        ],
    }
    text = "Findings: 4321; evidence not collected: 77."
    assert check(tmp_path, slug, [*data, counters], comment(text, token)) == ()


def test_status_count_does_not_excuse_a_foreign_number(tmp_path, audit):
    slug, token, data = audit
    counters = {"type": "counters", "items": [{"key": "findings", "count": 4321}]}
    warnings = check(
        tmp_path, slug, [*data, counters], comment("Findings: 4321; roles 987654.", token)
    )
    assert len(warnings) == 1
    assert "987654" in warnings[0]
    assert "report counts" in warnings[0]


def test_foreign_number_warns_but_does_not_reject(tmp_path, audit):
    slug, token, data = audit
    warnings = check(tmp_path, slug, data, comment("There are 987654 operator roles.", token))
    assert len(warnings) == 1
    assert "987654" in warnings[0]


def test_number_present_in_the_item_page_does_not_warn(tmp_path, audit):
    slug, token, data = audit
    assert "operator" in data[1]["text"]
    year = "2025"
    # The page states the snapshot name with its timestamp; a figure from the page is allowed.
    assert year in data[1]["text"]
    assert check(tmp_path, slug, data, comment(f"Collected in {year}.", token)) == ()


def test_number_present_in_cited_evidence_does_not_warn(tmp_path, audit):
    slug, token, _ = audit
    only_title = [{"type": "title", "text": "5.3 Item"}]
    # The cited evidence entry holds the AWS account id used by the synthetic role ARN.
    assert check(tmp_path, slug, only_title, comment("Account 123456789012 owns it.", token)) == ()


def test_table_like_block_of_figures_is_rejected(tmp_path, audit):
    slug, token, data = audit
    table = "Roles\n| a | 10 | 20 |\n| b | 30 | 40 |\n| c | 50 | 60 |"
    with pytest.raises(ReportError, match="table"):
        check(tmp_path, slug, data, comment(table, token))


def test_digit_only_lines_are_rejected_as_a_table(tmp_path, audit):
    slug, token, data = audit
    figures = "Roles\n10 20 30\n40 50 60\n70 80 90"
    with pytest.raises(ReportError, match="table"):
        check(tmp_path, slug, data, comment(figures, token))


def test_prose_with_one_pipe_or_few_numbers_is_not_a_table(tmp_path, audit):
    slug, token, data = audit
    prose = "Operator | reviewer share one policy.\nSee the page."
    assert check(tmp_path, slug, data, comment(prose, token)) == ()


def test_missing_comment_warns_naming_each_item_and_never_raises():
    blocks = parse_blocks(
        [
            {"type": "title", "text": "5.3 Roles"},
            {"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": "x"},
            {"type": "title", "text": "5.4 Policies"},
            {"type": "item_data", "item": "5.4", "page": 1, "pages": 1, "text": "y"},
            comment("Only here.", "x"),
        ]
    )
    warnings = missing_comment_warnings(blocks)
    assert len(warnings) == 1
    assert "5.3" in warnings[0] and "5.4" not in warnings[0]


def test_no_missing_comment_warning_when_every_item_has_one():
    blocks = parse_blocks(
        [
            {"type": "title", "text": "5.3 Roles"},
            {"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": "x"},
            comment("Here.", "x"),
        ]
    )
    assert missing_comment_warnings(blocks) == ()
