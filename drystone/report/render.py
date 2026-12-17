"""Render validated report blocks as one self-contained HTML document.

Every piece of text passes through sanitize_text and html.escape. The document has no
script, no external asset and no remote URL, and a Content-Security-Policy that forbids
scripts and loads from anywhere else.
"""

import html
import re
from collections.abc import Sequence
from dataclasses import dataclass

from drystone.brand import TOKYO_NIGHT, sanitize_text
from drystone.mcp.i18n import engine_text
from drystone.project.models import PROJECT_LANGUAGES, ProjectLanguage

from .blocks import (
    CountersBlock,
    EvidenceBlock,
    ExecutiveSummaryBlock,
    FindingsBlock,
    ItemCommentBlock,
    ItemDataBlock,
    LimitsBlock,
    NoteBlock,
    NoticeBlock,
    ParagraphBlock,
    ReadableBlock,
    ReadableNoteBlock,
    ReadableTableBlock,
    ReportBlock,
    ReportError,
    RowLimitBlock,
    SummaryFindingsBlock,
    TableBlock,
    TitleBlock,
    ToneCell,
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
        if _repeats_name(block, header.name):
            continue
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
        # With a readable table the row limit notice sits in Full item data, not in the title.
        if limit and limit.shown and not _has_readable_table(content):
            range_label = engine_text(
                "report.row_range", lang, start=limit.start, end=limit.start + limit.shown - 1
            )
            title = f"{title} · {range_label}"
        return (
            f'<details id="s-{number}" open><summary>{_e(title)}</summary>'
            + _section_body(content, lang)
            + "</details>"
        )

    body = "".join(
        section(number, title, content) for number, (title, content) in enumerate(sections, start=1)
    )
    snapshot = _e(header.snapshot_id) if header.snapshot_id else label("not_recorded")
    draft = label("draft")
    masked = f'<p class="masked draft">{label("masked")}</p>' if header.masked else ""
    title = f"{label('title')} · {_e(header.project_name)}"
    return (
        "<!doctype html>\n"
        f'<html lang="{lang}">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">\n'
        '<meta name="referrer" content="no-referrer">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{title}</title>\n<style>{_css()}</style>\n</head>\n<body>\n"
        '<header class="report-header">\n'
        f"{_wordmark()}\n"
        f'<div class="markers"><p class="draft">{draft}</p>{masked}</div>\n'
        f"<h1>{label('title')}</h1>\n"
        '<dl class="meta">'
        f"<dt>{label('project')}</dt><dd>{_e(header.project_name)}</dd>"
        f"<dt>{label('date')}</dt><dd>{_e(header.date)}</dd>"
        f"<dt>{label('snapshot')}</dt><dd>{snapshot}</dd>"
        + (f"<dt>{label('name')}</dt><dd>{_e(header.name)}</dd>" if header.name else "")
        + (f"<dt>{label('scope')}</dt><dd>{_e(header.scope)}</dd>" if header.scope else "")
        + f"<dt>{label('state')}</dt><dd>{draft}</dd>"
        + "</dl>\n</header>\n"
        + "".join(
            _summary_html(block, lang)
            if isinstance(block, ExecutiveSummaryBlock)
            else _block_html(block, lang)
            for block in intro
        )
        + f'<nav class="index"><h2>{label("index")}</h2><ol>{index}</ol></nav>\n'
        + f"<main>{body}</main>\n"
        + f'<footer class="report-footer">Drystone · {label("title")} · {draft} · '
        f"{_e(header.project_name)} · {_e(header.date)}</footer>\n</body>\n</html>\n"
    )


def _e(value: str) -> str:
    return html.escape(sanitize_text(value), quote=True)


# The compact Drystone mark of the Claude Code mod (plugins/drystone-mod/hooks/register.tsx).
_WORDMARK_ROWS = (
    "▄████▄  ▄█████▄ ██  ██ ▄█████▄ ██████ ▄█████▄ ██▄  ██ ▄█████",
    "██  ▀█▄ ██  ▄█▀ ██▄▄██ ██   ▀▀   ██   ██   ██ ████▄██ ██  ▀▀",
    "██   ██ █████▀   ▀██▀  ▀█████▄   ██   ██   ██ ██ ▀███ █████",
    "██  ▄█▀ ██ ▀██▄   ██   ▄▄   ██   ██   ██   ██ ██   ██ ██  ▄▄",
    "█████▀  ██   ██   ██   ▀█████▀   ██   ▀█████▀ ██   ██ ▀████▀",
)


def _wordmark() -> str:
    rows = "".join(f"<span>{_e(row)}</span>" for row in _WORDMARK_ROWS)
    return f'<div class="wordmark" role="img" aria-label="Drystone">{rows}</div>'


# Citations of an item page: the bracketed tokens, and the "Sources:" line of a table fact.
_CITED_KEY = re.compile(r"\[\[evidence:[A-Za-z0-9_.-]+/([a-z0-9_/-]+)@[a-z0-9-]+\]\]")
_SOURCES_LINE = re.compile(r"(?:^|\n)Sources: ([^\n]*)")
_SOURCE_ENTRY = re.compile(r"[A-Za-z0-9_.-]+/([a-z0-9_/-]+)@")


def _repeats_name(block: ReportBlock, name: str | None) -> bool:
    """The agent's paragraph that only repeats the report name: the header already shows it."""
    return (
        name is not None
        and isinstance(block, ParagraphBlock)
        and block.text.strip() == name.strip()
    )


def _has_readable_table(content: Sequence[ReportBlock]) -> bool:
    return any(isinstance(b, ReadableTableBlock) for b in content)


def _section_body(content: list[ReportBlock], lang: ProjectLanguage) -> str:
    """One item's blocks: each run of item pages is folded into a closed Full item data section,
    and the evidence keys of those pages close the item in one Sources line. With a readable
    table, the row limit notice joins that section as a quiet note."""
    tabled = _has_readable_table(content)
    parts: list[str] = []
    pages: list[ReportBlock] = []
    for block in content:
        if isinstance(block, ItemDataBlock) or (tabled and isinstance(block, RowLimitBlock)):
            pages.append(block)
            continue
        if pages:
            parts.append(_full_data_html(pages, lang))
            pages = []
        parts.append(_block_html(block, lang))
    if pages:
        parts.append(_full_data_html(pages, lang))
    keys = _source_keys(content)
    if keys:
        sources = _e(engine_text("report.sources", lang))
        parts.append(f'<p class="sources">{sources}: {_e(", ".join(keys))}</p>')
    return "".join(parts)


def _full_data_html(pages: Sequence[ReportBlock], lang: ProjectLanguage) -> str:
    """The item pages exactly as the item states them, closed by default."""
    summary = _e(engine_text("report.full_data", lang))
    inner = "".join(
        f'<p class="note">{_e(_row_limit_message(page, lang))}</p>'
        if isinstance(page, RowLimitBlock)
        else _block_html(page, lang)
        for page in pages
    )
    return f'<details class="full-data"><summary>{summary}</summary>{inner}</details>'


def _source_keys(content: list[ReportBlock]) -> list[str]:
    """The short evidence keys cited by the item pages, in order and each once."""
    keys: dict[str, None] = {}
    for block in content:
        if not isinstance(block, ItemDataBlock):
            continue
        for key in _CITED_KEY.findall(block.text):
            keys.setdefault(key, None)
        for line in _SOURCES_LINE.findall(block.text):
            for entry in line.split("; "):
                if match := _SOURCE_ENTRY.match(entry):
                    keys.setdefault(match[1], None)
    return list(keys)


def _block_html(block: ReportBlock | ReadableBlock, lang: ProjectLanguage) -> str:
    def label(key: str) -> str:
        return _e(engine_text(f"report.{key}", lang))

    if isinstance(block, ReadableTableBlock):
        return _readable_table_html(block, lang)
    if isinstance(block, ReadableNoteBlock):
        return f'<p class="note">{label("readable_note")}</p>'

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
        message = _row_limit_message(block, lang)
        return (
            f'<aside class="notice notice-limit"><strong>{label("notice.limit")}:</strong> '
            f"{_e(message)}</aside>"
        )
    if isinstance(block, FindingsBlock):
        items = "".join(
            f"<li><strong>{_e(item.title)}</strong> {_severity_pill(item.severity)} "
            f'{_status_pill(item.status)}<p class="text">{_e(item.text)}</p></li>'
            for item in block.items
        )
        return f'<section class="findings"><h3>{label("findings")}</h3><ul>{items}</ul></section>'
    if isinstance(block, SummaryFindingsBlock):
        items = "".join(
            f"<li><strong>{_e(item.title)}</strong> {_severity_pill(item.severity)} "
            f"{_status_pill(item.status)}</li>"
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


_TONE_CLASSES = {
    "danger": "sev-critical",
    "warning": "sev-high",
    "ok": "sev-low",
    "neutral": "sev-info",
}


def _row_limit_message(block: RowLimitBlock, lang: ProjectLanguage) -> str:
    key = "report.row_cap_from" if block.start > 1 else "report.row_cap"
    return engine_text(key, lang, shown=block.shown, total=block.total, start=block.start)


def _readable_table_html(block: ReadableTableBlock, lang: ProjectLanguage) -> str:
    head = "".join(f'<th scope="col">{_e(header)}</th>' for header in block.headers)
    rows = "".join(
        "<tr>" + "".join(f"<td>{_table_cell_html(cell)}</td>" for cell in row) + "</tr>"
        for row in block.rows
    )
    notice = ""
    if block.total > len(block.rows):
        message = engine_text("report.table.capped", lang, shown=len(block.rows), total=block.total)
        notice = f'<p class="note">{_e(message)}</p>'
    return (
        f'<figure class="table readable"><figcaption>{_e(block.caption)}</figcaption>'
        f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>{notice}</figure>"
    )


def _table_cell_html(cell: str | ToneCell) -> str:
    """A plain cell is escaped text; a toned cell is that text in the report's pill of its tone."""
    if isinstance(cell, ToneCell):
        return f'<span class="pill {_TONE_CLASSES[cell.tone]}">{_e(cell.text)}</span>'
    return _e(cell)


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


_WRAPPED_REF = re.compile(r"\[\[evidence:(.+)\]\]")
# The snapshot part may already carry a masked account tag (<ACCOUNT_1>-...).
_EVIDENCE_REF = re.compile(r"(?:<ACCOUNT_\d+>|[A-Za-z0-9_.-])+/([a-z0-9_/-]+)@[a-z0-9-]+")


def _short_citation(cite: str) -> str:
    """An evidence reference as its short key, the form the Sources line uses; others as written."""
    text = cite.strip()
    wrapped = _WRAPPED_REF.fullmatch(text)
    match = _EVIDENCE_REF.fullmatch(wrapped[1] if wrapped else text)
    return match[1] if match else cite


_RISK_CLASSES = {"high": "sev-high", "moderate": "sev-medium", "low": "sev-low"}


def _summary_html(block: ExecutiveSummaryBlock, lang: ProjectLanguage) -> str:
    """The executive summary: a box before the index, in four parts, with the risk pill."""
    heading = _e(engine_text("report.executive_summary", lang))
    parts = [f'<p class="text">{_e(block.assessment)}</p>']
    if block.empty:
        parts.append(f'<p class="text">{_e(engine_text("report.summary.no_highlights", lang))}</p>')
    else:
        items = "".join(f"<li>{_e(finding.text)}</li>" for finding in block.findings)
        findings_heading = _e(engine_text("report.summary.findings_heading", lang))
        parts.append(f'<p class="label">{findings_heading}</p><ul>{items}</ul>')
        parts.append(f'<p class="text">{_e(block.recommendations or "")}</p>')
    level = engine_text(f"report.summary.level.{block.risk}", lang)
    risk = _e(engine_text("report.summary.risk", lang, level=level))
    parts.append(
        f'<p class="risk"><span class="pill {_RISK_CLASSES[block.risk]}">{risk}</span></p>'
    )
    parts.append(f'<p class="text">{_e(block.closing)}</p>')
    return f'<section class="executive-summary"><h2>{heading}</h2>{"".join(parts)}</section>\n'


_SEVERITY_CLASSES = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
}


# The severity levels with a report-language label (engine keys severity.<level>).
_SEVERITY_LABELS = frozenset({"critical", "high", "medium", "low", "info"})


def _severity_pill(value: str, lang: ProjectLanguage | None = None) -> str:
    """The severity pill; with a language, its label is that language's severity word."""
    key = sanitize_text(value).strip().lower()
    css = _SEVERITY_CLASSES.get(key, "sev-info")
    label = engine_text(f"severity.{key}", lang) if lang and key in _SEVERITY_LABELS else value
    return f'<span class="pill {css}">{_e(label)}</span>'


def _status_pill(value: str) -> str:
    return f'<span class="pill status">{_e(value)}</span>'


def _css() -> str:
    return (
        ":root { color-scheme: light; --bg: #ffffff; --surface: #f7f7f8; --fg: #1b1a3a; "
        f"--muted: #6b7280; --line: #e5e7eb; --accent: {TOKYO_NIGHT.magenta}; "
        "--link: #6d4fd8; --warn: #b54708; --bad: #b42318; }\n"
        "*, *::before, *::after { box-sizing: border-box; }\n"
        "body { margin: 0 auto; max-width: 900px; padding: 2.5rem 1.25rem; background: var(--bg); "
        'color: var(--fg); font: 14px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, '
        "sans-serif; overflow-wrap: anywhere; }\n"
        ".wordmark { margin: 0 0 .9rem; font: 700 12px/1 ui-monospace, Menlo, monospace; "
        "letter-spacing: 0; white-space: pre; overflow-x: auto; }\n"
        ".wordmark span { display: block; margin: 0; padding: 0; line-height: 1; }\n"
        # Row colours: the mod's gradientColor(row, 5) over its three orange stops.
        ".wordmark span:nth-child(1) { color: #FF6A00; } "
        ".wordmark span:nth-child(2) { color: #FB7F0D; } "
        ".wordmark span:nth-child(3) { color: #F7931A; } "
        ".wordmark span:nth-child(4) { color: #FBA331; } "
        ".wordmark span:nth-child(5) { color: #FFB347; }\n"
        "h1 { font-size: 1.7rem; font-weight: 600; margin: .3rem 0 .8rem; color: var(--fg); }\n"
        "h2 { font-size: 1.1rem; font-weight: 500; color: var(--fg); }\n"
        "h3 { font-size: 1rem; font-weight: 500; color: var(--fg); margin: .9rem 0 .3rem; }\n"
        "a { color: var(--link); }\n"
        ".markers { display: flex; flex-wrap: wrap; gap: .4rem; margin: 0 0 .9rem; }\n"
        ".markers p { margin: 0; }\n"
        ".draft { display: inline-block; border: 1px solid #fedf89; background: #fffaeb; "
        "color: #b54708; padding: .1rem .65rem; border-radius: 999px; "
        "text-transform: uppercase; letter-spacing: .06em; font-size: .72rem; font-weight: 600; }\n"
        ".draft.masked { border-color: var(--line); background: var(--surface); "
        "color: var(--muted); }\n"
        ".meta { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1rem; "
        "margin: 0; } .meta dt { color: var(--muted); } .meta dd { margin: 0; }\n"
        "nav.index ol { padding-left: 1.2rem; }\n"
        ".counters { list-style: none; display: flex; flex-wrap: wrap; gap: .5rem; "
        "padding: 0; margin: .6rem 0; }\n"
        ".counters li { border: 1px solid var(--line); background: var(--surface); "
        "border-radius: 999px; padding: .15rem .75rem; font-size: .85rem; color: var(--fg); }\n"
        ".note { color: var(--muted); margin: .3rem 0; }\n"
        "details { margin: 1.8rem 0 0; padding-top: 1rem; border-top: 1px solid var(--line); }\n"
        "summary { cursor: pointer; list-style: none; font-size: 1.3rem; font-weight: 500; "
        "color: var(--fg); margin-bottom: .6rem; }\n"
        "summary::-webkit-details-marker { display: none; }\n"
        'summary::before { content: "\\25BE"; display: inline-block; width: 1.1em; '
        "color: var(--muted); font-size: .9em; }\n"
        'details:not([open]) > summary::before { content: "\\25B8"; }\n'
        "li { margin: .35rem 0; }\n"
        ".text { white-space: pre-wrap; }\n"
        "pre.page, ul.citations { background: var(--surface); border: 1px solid var(--line); "
        "border-radius: 8px; font: 12.5px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }\n"
        "pre.page { white-space: pre-wrap; padding: .7rem .9rem; overflow-x: auto; "
        "margin: .4rem 0; }\n"
        "ul.citations { padding: .5rem .9rem .5rem 2.2rem; margin: .3rem 0; }\n"
        ".executive-summary { margin: 1.2rem 0; padding: .9rem 1.1rem; background: var(--surface); "
        "border: 1px solid var(--line); border-left: 4px solid var(--accent); "
        "border-radius: 8px; }\n"
        ".executive-summary h2 { margin: 0 0 .4rem; } .executive-summary ul { margin: 0; "
        "padding-left: 1.3rem; } .executive-summary .citations { font-size: 12px; }\n"
        "figure.table { margin: .9rem 0; border: 1px solid var(--line); border-radius: 8px; "
        "overflow: hidden; } figure.table figcaption { padding: .5rem 14px 0; font-size: .85rem; "
        "color: var(--muted); }\n"
        # Words in table cells never break mid-word; a wide table scrolls inside its box.
        "figure.table.readable { overflow-x: auto; } "
        "figure.table.readable th, figure.table.readable td { overflow-wrap: normal; "
        "word-break: normal; }\n"
        "table { width: 100%; border-collapse: collapse; font-size: .9rem; }\n"
        "th, td { padding: 10px 14px; text-align: left; vertical-align: top; "
        "border-top: 1px solid var(--line); } "
        "thead th { background: var(--surface); font-weight: 600; color: var(--fg); "
        "border-top: 0; }\n"
        ".pill { display: inline-block; border: 1px solid; border-radius: 999px; "
        "padding: 0 .55rem; font-size: .78rem; line-height: 1.6; white-space: nowrap; }\n"
        ".sev-critical { color: #b42318; background: #fef3f2; border-color: #fda29b; }\n"
        ".sev-high { color: #b54708; background: #fffaeb; border-color: #fedf89; }\n"
        ".sev-medium { color: #175cd3; background: #eff8ff; border-color: #b2ddff; }\n"
        ".sev-low { color: #067647; background: #ecfdf3; border-color: #abefc6; }\n"
        ".sev-info, .status { color: #475467; background: #f2f4f7; border-color: #d0d5dd; }\n"
        ".sev-critical, .sev-high, .sev-medium, .sev-low, .sev-info { font-weight: 700; }\n"
        ".status { font-weight: 500; }\n"
        ".notice { display: block; border-left: 4px solid #98a2b3; background: var(--surface); "
        "border-radius: 0 8px 8px 0; padding: .6rem .9rem; margin: .7rem 0; }\n"
        ".notice-warning { border-left-color: #dc6803; background: #fffaeb; }\n"
        ".notice-limit { border-left-color: #d92d20; background: #fef3f2; }\n"
        ".agent-text, .agent-comment { border-left: 4px solid var(--accent); "
        "background: #faf7ff; border-radius: 0 8px 8px 0; padding: .3rem 1rem .5rem; "
        "margin: .9rem 0; }\n"
        ".agent-text .notice { background: var(--bg); }\n"
        ".agent-text > .label, .agent-comment .label { color: #6d4fd8; }\n"
        ".label { font-size: .75rem; text-transform: uppercase; letter-spacing: .06em; "
        "color: var(--muted); margin: .4rem 0 .1rem; }\n"
        "details.full-data { margin: .6rem 0 0; padding-top: 0; border-top: 0; }\n"
        "details.full-data > summary { font-size: .9rem; font-weight: 500; "
        "color: var(--muted); margin-bottom: .3rem; }\n"
        ".sources { color: var(--muted); font-size: .8rem; margin: .6rem 0 0; }\n"
        ".report-footer { margin-top: 2.5rem; padding-top: .7rem; "
        "border-top: 1px solid var(--line); color: var(--muted); font-size: .8rem; }\n"
        "@media print { :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; "
        "--fg: #000000; --muted: #333333; --line: #999999; --accent: #000000; --link: #000000; "
        "--warn: #000000; --bad: #000000; } body { max-width: none; padding: 0; "
        "-webkit-print-color-adjust: exact; print-color-adjust: exact; } "
        "a { color: inherit; text-decoration: none; } .draft { color: #000000; "
        "border-color: #000000; } }\n"
    )
