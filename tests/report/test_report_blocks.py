"""The on-demand report accepts only the closed block set, validated before rendering."""

import pytest

from drystone.report import ReportError, parse_blocks

CLOSED_TYPES = [
    "title",
    "paragraph",
    "table",
    "findings",
    "notice",
    "evidence",
    "limits",
    "item_comment",
]


def test_every_closed_block_type_is_accepted(all_blocks):
    blocks = parse_blocks(all_blocks)

    assert [block.type for block in blocks] == CLOSED_TYPES


@pytest.mark.parametrize(
    "raw",
    [
        {"type": "html", "html": "<b>raw</b>"},
        {"type": "script", "text": "alert(1)"},
        {"type": "iframe", "text": "https://example.invalid"},
        {"type": "paragraph", "text": "ok", "html": "<img src=x>"},
        {"type": "paragraph"},
        {"text": "no type given"},
        {"type": "table", "headers": ["A", "B"], "rows": [["1"]]},
        {"type": "item_comment", "text": "x" * 601, "citations": []},
        {"type": "notice", "level": "critical", "text": "unknown level"},
    ],
)
def test_unknown_types_raw_html_and_malformed_blocks_are_rejected(raw):
    with pytest.raises(ReportError):
        parse_blocks([raw])


def test_rejection_happens_for_the_whole_list_not_only_the_first_block(all_blocks):
    with pytest.raises(ReportError):
        parse_blocks([*all_blocks, {"type": "html", "html": "<p>x</p>"}])
