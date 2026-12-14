"""Observable HTML of the on-demand report: escaping, structure, labels and style."""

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


def test_dark_default_light_variant_and_print_style_use_the_brand_palette():
    html = render([{"type": "paragraph", "text": "text"}])

    assert "color-scheme: dark" in html
    assert "#1a1b26" in html  # Tokyo Night background, the dark default
    assert "prefers-color-scheme: light" in html
    assert "#e1e2e7" in html  # Tokyo Night Day background, the light variant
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
