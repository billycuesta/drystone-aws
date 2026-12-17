"""Observable HTML of the on-demand report: escaping, structure, labels and style."""

from html import escape
from html.parser import HTMLParser

import pytest

from drystone.report import ReportHeader, parse_blocks, render_report

PAYLOAD = '<script>alert("x")</script>" onmouseover="steal()'
URL_ATTRIBUTES = ("href", "src", "action", "formaction", "srcset", "data", "poster", "background")


class Parsed(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


def parse(html: str) -> Parsed:
    parsed = Parsed()
    parsed.feed(html)
    parsed.close()
    return parsed


def header(language="en", **overrides) -> ReportHeader:
    values = {
        "project_name": "Acme Audit",
        "date": "2026-12-10",
        "snapshot_id": "snap-0042",
        "language": language,
    }
    return ReportHeader(**(values | overrides))


def render(raw_blocks, language="en", **overrides) -> str:
    return render_report(parse_blocks(raw_blocks), header(language, **overrides))


def test_hostile_text_is_escaped_in_every_slot_and_never_becomes_markup(all_blocks):
    html = render(all_blocks, project_name=PAYLOAD)
    parsed = parse(html)

    assert "script" not in [tag for tag, _ in parsed.tags]
    assert not any("onmouseover" in attrs for _, attrs in parsed.tags)
    assert "&lt;script&gt;" in html
    joined = "".join(parsed.text)
    # title, paragraph, table caption, header, cell, finding title and text, notice, evidence,
    # limits, comment text and citation, plus the project name in the header and the title tag
    assert joined.count(PAYLOAD) >= 14


def test_output_has_no_scripts_external_assets_or_remote_urls(all_blocks):
    html = render(all_blocks)
    parsed = parse(html)
    forbidden = {"script", "link", "img", "iframe", "object", "embed", "form", "frame"}

    assert not forbidden & {tag for tag, _ in parsed.tags}
    for _, attrs in parsed.tags:
        for name in URL_ATTRIBUTES:
            value = attrs.get(name)
            assert value is None or value.startswith("#"), (name, value)
    assert "url(" not in html.lower()
    assert "@import" not in html.lower()
    assert "http://" not in html.lower() and "https://" not in html.lower()


def test_content_security_policy_forbids_scripts_and_remote_loads(all_blocks):
    parsed = parse(render(all_blocks))
    csp = [
        attrs["content"]
        for tag, attrs in parsed.tags
        if tag == "meta" and attrs.get("http-equiv", "").lower() == "content-security-policy"
    ]

    assert len(csp) == 1
    policy = csp[0]
    assert "default-src 'none'" in policy
    assert "script-src 'none'" in policy
    assert "unsafe-inline" not in policy.split("script-src")[1].split(";")[0]


def test_header_shows_project_date_snapshot_and_draft_mark_in_each_language(all_blocks):
    english = parse(render(all_blocks, "en")).text
    spanish = parse(render(all_blocks, "es")).text

    assert "Acme Audit" in "".join(english) and "2026-12-10" in "".join(english)
    assert "snap-0042" in "".join(english)
    assert "Draft deliverable" in "".join(english)
    assert "Entregable preliminar" in "".join(spanish)
    assert "snap-0042" in "".join(spanish)


def test_index_links_to_one_collapsible_section_per_title():
    html = render(
        [
            {"type": "title", "text": "IAM users"},
            {"type": "paragraph", "text": "Summary of users."},
            {"type": "title", "text": "Exposed ports"},
            {"type": "paragraph", "text": "Summary of ports."},
        ]
    )
    parsed = parse(html)
    details = [attrs for tag, attrs in parsed.tags if tag == "details"]
    ids = {attrs["id"] for attrs in details}
    links = [attrs["href"] for tag, attrs in parsed.tags if tag == "a" and "href" in attrs]

    assert len(details) == 2
    assert all(attrs.get("id") for attrs in details)
    assert len(links) == 2
    assert {link[1:] for link in links} == ids


def test_table_rows_are_rendered_completely_without_truncation():
    rows = [[f"row-{index}", str(index)] for index in range(40)]
    html = render([{"type": "table", "headers": ["Name", "Count"], "rows": rows}])
    parsed = parse(html)
    body_rows = [tag for tag, _ in parsed.tags if tag == "tr"]

    assert len(body_rows) == 41  # header row plus every data row
    assert "row-39" in "".join(parsed.text)


def test_single_light_theme_with_violet_accent_and_print_style():
    html = render([{"type": "paragraph", "text": "text"}])

    assert "color-scheme: light" in html
    assert "#ffffff" in html  # report background, light theme only
    assert "#1b1a3a" in html  # report text colour
    assert "#bb9af7" in html  # TOKYO_NIGHT magenta, the accent
    assert "prefers-color-scheme" not in html
    assert "#1a1b26" not in html  # Tokyo Night night background is gone from the report
    assert "#e1e2e7" not in html  # Tokyo Night Day background is gone from the report
    assert "@media print" in html


@pytest.mark.parametrize(
    "language,label,absent",
    [
        ("en", "Index", "Índice"),
        ("es", "Índice", "Index"),
    ],
)
def test_labels_follow_the_session_language(language, label, absent, all_blocks):
    html = render(all_blocks, language)
    text = "".join(parse(html).text)

    assert f'<html lang="{language}">' in html
    assert label in text
    assert absent not in text


def test_item_comment_is_labelled_as_agent_text_and_lists_its_citations():
    html = render(
        [
            {
                "type": "item_comment",
                "text": "The policy is open.",
                "citations": ["snap-0042/iam/policy.json"],
            }
        ]
    )
    text = "".join(parse(html).text)

    assert 'class="agent-comment"' in html
    assert "Agent comment" in text
    assert "snap-0042/iam/policy.json" in text


def test_notice_levels_and_limits_are_rendered_before_findings_in_a_section():
    html = render(
        [
            {"type": "title", "text": "Item"},
            {"type": "limits", "items": ["Region eu-west-1 not read"]},
            {
                "type": "findings",
                "items": [
                    {"title": "Finding", "severity": "high", "status": "proposed", "text": "Detail"}
                ],
            },
        ]
    )

    assert html.index("Region eu-west-1 not read") < html.index("Finding")


WORDMARK_ROWS = [
    "▄████▄  ▄█████▄ ██  ██ ▄█████▄ ██████ ▄█████▄ ██▄  ██ ▄█████",
    "██  ▀█▄ ██  ▄█▀ ██▄▄██ ██   ▀▀   ██   ██   ██ ████▄██ ██  ▀▀",
    "██   ██ █████▀   ▀██▀  ▀█████▄   ██   ██   ██ ██ ▀███ █████",
    "██  ▄█▀ ██ ▀██▄   ██   ▄▄   ██   ██   ██   ██ ██   ██ ██  ▄▄",
    "█████▀  ██   ██   ██   ▀█████▀   ██   ▀█████▀ ██   ██ ▀████▀",
]
WORDMARK_COLORS = ["#FF6A00", "#FB7F0D", "#F7931A", "#FBA331", "#FFB347"]
CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src 'none'; "
    "font-src 'none'; base-uri 'none'; form-action 'none'"
)


def test_header_shows_the_compact_drystone_mark_before_the_title():
    html = render([{"type": "paragraph", "text": "text"}])
    start = html.index('<div class="wordmark"')
    pre = html[start : html.index("</div>", start)]

    assert html.index('class="wordmark"') < html.index("<h1>")
    assert "Drystone</p>" not in html
    assert 'role="img" aria-label="Drystone"' in pre
    for row in WORDMARK_ROWS:
        assert f"<span>{row}</span>" in pre


def test_wordmark_uses_the_mod_orange_gradient_row_by_row_in_css_only():
    html = render([{"type": "paragraph", "text": "text"}])

    for number, color in enumerate(WORDMARK_COLORS, start=1):
        assert f".wordmark span:nth-child({number}) {{ color: {color}; }}" in html
    wordmark_rule = html[html.index(".wordmark {") : html.index("}", html.index(".wordmark {"))]
    assert "background" not in wordmark_rule
    assert "url(" not in html.lower()


def test_item_sections_start_open_with_a_visible_triangle_marker():
    html = render(
        [
            {"type": "title", "text": "IAM users"},
            {"type": "paragraph", "text": "Summary."},
            {"type": "title", "text": "Exposed ports"},
            {"type": "paragraph", "text": "Summary."},
        ]
    )
    details = [attrs for tag, attrs in parse(html).tags if tag == "details"]

    assert len(details) == 2
    assert all("open" in attrs for attrs in details)
    assert 'summary::before { content: "\\25BE";' in html  # open: ▾
    assert 'details:not([open]) > summary::before { content: "\\25B8"; }' in html  # closed: ▸


def test_content_security_policy_is_unchanged_by_the_report_look():
    html = render([{"type": "paragraph", "text": "text"}])
    policy = [
        attrs["content"]
        for tag, attrs in parse(html).tags
        if tag == "meta" and attrs.get("http-equiv", "").lower() == "content-security-policy"
    ]

    assert policy == [CSP]


def test_snapshot_label_is_instantanea_in_spanish_and_snapshot_in_english():
    spanish = "".join(parse(render([], "es")).text)
    english = "".join(parse(render([], "en")).text)

    assert "Instantánea" in spanish
    assert "Foto" not in spanish
    assert "Snapshot" in english


def test_item_pages_fold_into_a_closed_full_item_data_section_with_the_exact_text():
    page = 'Item 5.3 | Title\nrow "one" & <two>\n[[evidence:snap-0042/iam/users@global]]'
    html = render(
        [
            {"type": "title", "text": "5.3 Broad"},
            {"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": page},
        ]
    )

    assert '<details class="full-data"><summary>Full item data</summary>' in html
    assert escape(page, quote=True) in html
    assert html.index('class="full-data"') < html.index(escape(page, quote=True))


def test_full_item_data_is_labelled_in_spanish():
    html = render(
        [
            {"type": "title", "text": "5.3 Amplio"},
            {"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": "x"},
        ],
        "es",
    )

    assert "<summary>Datos completos</summary>" in html


def test_sources_line_lists_each_short_key_once_at_the_foot_of_the_item():
    page = (
        "Item 5.3 | Title\n"
        "Sources: snap-0042/iam/roles@global; snap-0042/iam/users@global, eu-west-1\n"
        "[[evidence:snap-0042/iam/users@global]]\n"
        "[[evidence:snap-0042/iam/roles@global]]"
    )
    html = render(
        [
            {"type": "title", "text": "5.3 Broad"},
            {"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": page},
        ]
    )

    assert '<p class="sources">Sources: iam/users, iam/roles</p>' in html
    assert html.count("Sources: iam/users") == 1
    assert html.index("</details>", html.index('class="full-data"')) < html.index(
        '<p class="sources">'
    )
    assert "[[evidence:snap-0042/iam/users@global]]" in html[: html.index('<p class="sources">')]


def test_item_without_citations_has_no_sources_line():
    html = render(
        [
            {"type": "title", "text": "5.3 Broad"},
            {"type": "item_data", "item": "5.3", "page": 1, "pages": 1, "text": "Item 5.3"},
        ]
    )

    assert 'class="sources"' not in html
