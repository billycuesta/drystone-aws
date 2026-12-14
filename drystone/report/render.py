"""Render validated report blocks as one self-contained HTML document.

Every piece of text passes through sanitize_text and html.escape. The document has no
script, no external asset and no remote URL, and a Content-Security-Policy that forbids
scripts and loads from anywhere else.
"""

import html
import re
from collections.abc import Sequence
from dataclasses import dataclass

from drystone.brand import TOKYO_NIGHT, TOKYO_NIGHT_DAY, Palette, sanitize_text
from drystone.mcp.i18n import engine_text
from drystone.project.models import PROJECT_LANGUAGES, ProjectLanguage

from .blocks import (
    CountersBlock,
    EvidenceBlock,
    FindingsBlock,
    ItemCommentBlock,
    ItemDataBlock,
    LimitsBlock,
    NoteBlock,
    NoticeBlock,
    ParagraphBlock,
    ReportBlock,
    ReportError,
    RowLimitBlock,
    SummaryFindingsBlock,
    TableBlock,
    TitleBlock,
)

_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src 'none'; "
    "font-src 'none'; base-uri 'none'; form-action 'none'"
)


@dataclass(frozen=True)
class ReportHeader:
    project_name: str
    date: str
    snapshot_id: str | None
    language: ProjectLanguage
    masked: bool = False
    name: str | None = None
    scope: str | None = None

    def __post_init__(self) -> None:
        if self.language not in PROJECT_LANGUAGES:
            raise ReportError("unsupported report language")
        if not _DATE.fullmatch(self.date):
            raise ReportError("report date must be YYYY-MM-DD")
        if not sanitize_text(self.project_name).strip() or len(self.project_name) > 200:
            raise ReportError("project name is required and must be at most 200 characters")
        if self.snapshot_id is not None and len(self.snapshot_id) > 120:
            raise ReportError("snapshot id must be at most 120 characters")


def render_report(blocks: Sequence[ReportBlock], header: ReportHeader) -> str:
    lang = header.language
    intro: list[ReportBlock] = []
    sections: list[tuple[str, list[ReportBlock]]] = []
    for block in blocks:
        if isinstance(block, TitleBlock):
            sections.append((block.text, []))
        elif sections:
            sections[-1][1].append(block)
        else:
            intro.append(block)

    def label(key: str) -> str:
        return _e(engine_text(f"report.{key}", lang))

    index = "".join(
        f'<li><a href="#s-{number}">{_e(title)}</a></li>'
        for number, (title, _) in enumerate(sections, start=1)
    )

    def section(number: int, title: str, content: list[ReportBlock]) -> str:
        limit = next((b for b in content if isinstance(b, RowLimitBlock)), None)
        if limit and limit.shown:
            range_label = engine_text(
                "report.row_range", lang, start=limit.start, end=limit.start + limit.shown - 1
            )
            title = f"{title} · {range_label}"
        return (
            f'<details id="s-{number}" open><summary>{_e(title)}</summary>'
            + "".join(_block_html(block, lang) for block in content)
            + "</details>"
        )

    body = "".join(
        section(number, title, content) for number, (title, content) in enumerate(sections, start=1)
    )
    snapshot = _e(header.snapshot_id) if header.snapshot_id else label("not_recorded")
    draft = label("draft")
    masked = f'<p class="masked draft">{label("masked")}</p>\n' if header.masked else ""
    title = f"{label('title')} · {_e(header.project_name)}"
    return (
        "<!doctype html>\n"
        f'<html lang="{lang}">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">\n'
        '<meta name="referrer" content="no-referrer">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{title}</title>\n<style>{_css()}</style>\n</head>\n<body>\n"
        '<header class="report-header">\n'
        f'<p class="draft">{draft}</p>\n{masked}<h1>{label("title")}</h1>\n'
        '<dl class="meta">'
        f"<dt>{label('project')}</dt><dd>{_e(header.project_name)}</dd>"
        f"<dt>{label('date')}</dt><dd>{_e(header.date)}</dd>"
        f"<dt>{label('snapshot')}</dt><dd>{snapshot}</dd>"
        + (f"<dt>{label('name')}</dt><dd>{_e(header.name)}</dd>" if header.name else "")
        + (f"<dt>{label('scope')}</dt><dd>{_e(header.scope)}</dd>" if header.scope else "")
        + f"<dt>{label('state')}</dt><dd>{draft}</dd>"
        + "</dl>\n</header>\n"
        + "".join(_block_html(block, lang) for block in intro)
        + f'<nav class="index"><h2>{label("index")}</h2><ol>{index}</ol></nav>\n'
        + f"<main>{body}</main>\n"
        + f'<footer class="draft">{draft}</footer>\n</body>\n</html>\n'
    )


def _e(value: str) -> str:
    return html.escape(sanitize_text(value), quote=True)


def _block_html(block: ReportBlock, lang: ProjectLanguage) -> str:
    def label(key: str) -> str:
        return _e(engine_text(f"report.{key}", lang))

    if isinstance(block, (ParagraphBlock, NoticeBlock, EvidenceBlock, LimitsBlock)):
        return (
            '<div class="agent-text">'
            f'<p class="label">{label("agent_text")}</p>{_free_html(block, label)}</div>'
        )
    if isinstance(block, TableBlock):
        caption = f"<figcaption>{_e(block.caption)}</figcaption>" if block.caption else ""
        head = "".join(f'<th scope="col">{_e(cell)}</th>' for cell in block.headers)
        rows = "".join(
            "<tr>" + "".join(f"<td>{_e(cell)}</td>" for cell in row) + "</tr>" for row in block.rows
        )
        return (
            f'<figure class="table">{caption}<table><thead><tr>{head}</tr></thead>'
            f"<tbody>{rows}</tbody></table></figure>"
        )
    if isinstance(block, ItemDataBlock):
        page = _e(engine_text("report.page", lang, page=block.page, pages=block.pages))
        return (
            f'<section class="item-data"><p class="label">{page}</p>'
            f'<pre class="page">{html.escape(block.text, quote=True)}</pre></section>'
        )
    if isinstance(block, RowLimitBlock):
        key = "report.row_cap_from" if block.start > 1 else "report.row_cap"
        message = engine_text(key, lang, shown=block.shown, total=block.total, start=block.start)
        return (
            f'<aside class="notice notice-limit"><strong>{label("notice.limit")}:</strong> '
            f"{_e(message)}</aside>"
        )
    if isinstance(block, FindingsBlock):
        items = "".join(
            f'<li><strong>{_e(item.title)}</strong> <span class="tag">{_e(item.severity)}</span> '
            f'<span class="tag">{_e(item.status)}</span><p class="text">{_e(item.text)}</p></li>'
            for item in block.items
        )
        return f'<section class="findings"><h3>{label("findings")}</h3><ul>{items}</ul></section>'
    if isinstance(block, SummaryFindingsBlock):
        items = "".join(
            f'<li><strong>{_e(item.title)}</strong> <span class="tag">{_e(item.severity)}</span> '
            f'<span class="tag">{_e(item.status)}</span></li>'
            for item in block.items
        )
        return f'<section class="findings"><h3>{label("findings")}</h3><ul>{items}</ul></section>'
    if isinstance(block, CountersBlock):
        counters = "".join(
            f"<li>{_e(engine_text(f'report.counter.{c.key}', lang))}: {c.count}</li>"
            for c in block.items
        )
        return f'<ul class="counters">{counters}</ul>'
    if isinstance(block, NoteBlock):
        message = _e(engine_text(f"report.note.{block.key}", lang, count=block.count))
        if block.key == "not_collected":
            return (
                f'<aside class="notice notice-limit"><strong>{label("notice.limit")}:</strong> '
                f"{message}</aside>"
            )
        return f'<p class="note">{message}</p>'
    if isinstance(block, ItemCommentBlock):
        citations = ""
        if block.citations:
            cited = "".join(f"<li>{_e(cite)}</li>" for cite in block.citations)
            citations = (
                f'<p class="label">{label("citations")}</p><ul class="citations">{cited}</ul>'
            )
        return (
            '<aside class="agent-comment">'
            f'<p class="label">{label("agent_comment")}</p>'
            f'<p class="text">{_e(block.text)}</p>{citations}</aside>'
        )
    raise ReportError("unknown report block")


def _free_html(block: ReportBlock, label) -> str:
    """The agent's free blocks; the caller wraps them in the labelled agent-text area."""
    if isinstance(block, ParagraphBlock):
        return f'<p class="text">{_e(block.text)}</p>'
    if isinstance(block, NoticeBlock):
        return (
            f'<aside class="notice notice-{_e(block.level)}">'
            f"<strong>{label(f'notice.{block.level}')}:</strong> {_e(block.text)}</aside>"
        )
    if isinstance(block, EvidenceBlock):
        return _list_section("evidence", "evidence", block.items, label)
    return _list_section("limits", "limits", block.items, label)  # LimitsBlock


def _list_section(css: str, key: str, items, label) -> str:
    rendered = "".join(f'<li class="text">{_e(item)}</li>' for item in items)
    return f'<section class="{css}"><h3>{label(key)}</h3><ul>{rendered}</ul></section>'


def _theme(palette: Palette) -> str:
    return (
        f"color-scheme: {palette.name}; --bg: {palette.bg}; --surface: {palette.black}; "
        f"--fg: {palette.fg}; --muted: {palette.comment}; --line: {palette.bright_black}; "
        f"--accent: {palette.blue}; --link: {palette.cyan}; --warn: {palette.yellow}; "
        f"--bad: {palette.red}"
    )


def _css() -> str:
    dark = _theme(TOKYO_NIGHT)
    light = _theme(TOKYO_NIGHT_DAY)
    return (
        f":root {{ {dark} }}\n"
        f"@media (prefers-color-scheme: light) {{ :root {{ {light} }} }}\n"
        "*, *::before, *::after { box-sizing: border-box; }\n"
        "body { margin: 0 auto; max-width: 72rem; padding: 2rem 1.25rem; background: var(--bg); "
        "color: var(--fg); font: 15px/1.55 system-ui, -apple-system, 'Segoe UI', sans-serif; "
        "overflow-wrap: anywhere; }\n"
        "h1 { font-size: 1.8rem; margin: .2rem 0 .6rem; color: var(--accent); }\n"
        "h2 { font-size: 1.15rem; } h3 { font-size: 1rem; color: var(--muted); }\n"
        "a { color: var(--link); }\n"
        ".draft { display: inline-block; border: 1px solid var(--warn); color: var(--warn); "
        "padding: .1rem .6rem; border-radius: 4px; text-transform: uppercase; "
        "letter-spacing: .08em; font-size: .75rem; }\n"
        ".meta { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1rem; "
        "margin: 0; } .meta dt { color: var(--muted); } .meta dd { margin: 0; }\n"
        "nav.index ol { padding-left: 1.2rem; }\n"
        ".counters { list-style: none; display: flex; flex-wrap: wrap; gap: .3rem 1.2rem; "
        "padding: 0; color: var(--muted); font-size: .9rem; }\n"
        ".note { color: var(--muted); margin: .3rem 0; }\n"
        "details { border-top: 1px solid var(--line); margin: 1.2rem 0; padding-top: .6rem; }\n"
        "summary { cursor: pointer; font-size: 1.1rem; font-weight: 600; color: var(--accent); }\n"
        ".text { white-space: pre-wrap; }\n"
        "pre.page { white-space: pre-wrap; background: var(--surface); border: 1px solid "
        "var(--line); border-radius: 4px; padding: .6rem .8rem; font: 13px/1.45 ui-monospace, "
        "SFMono-Regular, Menlo, monospace; overflow-x: auto; }\n"
        "figure { margin: .8rem 0; } figcaption { color: var(--muted); font-size: .9rem; }\n"
        "table { width: 100%; border-collapse: collapse; font-size: .9rem; }\n"
        "th, td { border: 1px solid var(--line); padding: .3rem .5rem; text-align: left; "
        "vertical-align: top; } th { color: var(--muted); }\n"
        ".notice { display: block; border-left: 3px solid var(--accent); padding: .3rem .8rem; "
        "margin: .6rem 0; } .notice-warning { border-color: var(--warn); } "
        ".notice-limit { border-color: var(--bad); }\n"
        ".agent-text { border-left: 3px dashed var(--warn); padding: .1rem .8rem; "
        "margin: .8rem 0; } .agent-text > .label { color: var(--warn); }\n"
        ".agent-comment { border-left: 3px solid var(--accent); padding: .3rem .8rem; "
        "margin: .8rem 0; } .agent-comment .label { color: var(--accent); }\n"
        ".label { font-size: .75rem; text-transform: uppercase; letter-spacing: .06em; "
        "color: var(--muted); margin: .4rem 0 .1rem; }\n"
        ".tag { border: 1px solid var(--line); border-radius: 3px; padding: 0 .35rem; "
        "font-size: .8rem; color: var(--muted); }\n"
        "@media print { :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; "
        "--fg: #000000; --muted: #333333; --line: #999999; --accent: #000000; --link: #000000; "
        "--warn: #000000; --bad: #000000; } body { max-width: none; padding: 0; "
        "-webkit-print-color-adjust: exact; print-color-adjust: exact; } "
        "a { color: inherit; text-decoration: none; } .draft { color: #000000; "
        "border-color: #000000; } }\n"
    )
