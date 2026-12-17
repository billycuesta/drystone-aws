"""Data blocks requested by reference: item pages come from the phase_facts tool itself.

The report never retypes data. The tool registered by register_reading_tools is called in
an in-memory server, so privacy gating, filters, pagination and declared gaps are exactly
what the auditor sees in the conversation. Only the per-call random wrapper delimiters are
removed; the page text, including citation markers, is kept as the page states it.
"""

import re
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from mcp.server.mcpserver import MCPServer
from mcp.types import TextContent

from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import (
    _REPORT_PAGE_CAPTURE,
    register_reading_tools,
    render_report_cached_page,
)
from drystone.phases.loader import CatalogError, get_item_title, get_phase
from drystone.privacy.gate import PrivacyLeakError
from drystone.project.models import PROJECT_LANGUAGES, ProjectLanguage, resolve_project_language
from drystone.project.store import ProjectError, load_project

from .blocks import (
    ReadableBlock,
    ReadableNoteBlock,
    ReadableTableBlock,
    ReportBlock,
    ReportError,
    parse_blocks,
)
from .readable import readable_tables

# Every filter phase_facts accepts, except the item and the page that this module drives.
# topic is excluded: a topic page is not an item page and cannot be requested.
FILTERS = frozenset(
    {
        "identity",
        "identity_kind",
        "administrative_only",
        "policy",
        "family",
        "region",
        "vpc",
        "resources",
        "runtime",
        "role",
        "resource_type",
        "severity",
        "exposure",
        "route",
    }
)
MAX_PAGES = 500
# Reject oversized requests after the first page, before traversing the saved snapshot.
REPORT_PAGE_BUDGET = 16
REPORT_SECONDS_BUDGET = 90
# Rows per item in one report. Fixed by Drystone: never a request argument. A row is one
# non-empty line of an item page below its heading (a pretty-printed JSON fact counts per line).
ROW_CAP = 200
MAX_ROW_OFFSET = 100_000
_ITEM_ID = re.compile(r"\d{1,2}\.\d{1,3}")
_LONG_READ_NOTICE = re.compile(r"\n(?:Long read: |Lectura larga: )[^\n]*\Z")

_PAGE_TEMPLATE = "Page {page} of {total}"  # the fixed English header of item and index pages


def _header_pattern(template: str) -> str:
    """A regex for one header template, with digits in place of page and total."""
    parts = re.split(r"(\{page\}|\{total\})", template)
    return "".join(r"(\d+)" if part in ("{page}", "{total}") else re.escape(part) for part in parts)


def _page_header_patterns() -> tuple[tuple[re.Pattern[str], bool], ...]:
    """Every header the reading tools can emit: the English form and each language label.

    The flag says whether the total comes before the page in that template.
    """
    templates = {_PAGE_TEMPLATE}
    for language in PROJECT_LANGUAGES:
        templates.add(engine_text("segmentation.page", language, page="{page}", total="{total}"))
    return tuple(
        (re.compile(_header_pattern(t) + r"\n"), t.index("{total}") < t.index("{page}"))
        for t in sorted(templates)
    )


_PAGE_HEADERS = _page_header_patterns()
_OPEN = re.compile(r'<drystone-untrusted nonce="([0-9a-f]{32})" source="[^"\n]*">\n')


async def item_data_blocks(
    slug: str,
    root: Path,
    *,
    items: Sequence[str] | None = None,
    phase: str | None = None,
    filters: Mapping[str, object] | None = None,
    row_offset: int = 0,
    progress: Callable[[int, int], Awaitable[None]] | None = None,
    cache: dict | None = None,
) -> tuple[ReportBlock | ReadableBlock, ...]:
    """A title block per item, then its rows from row_offset on, at most ROW_CAP of them.

    Rows are counted across all the item's pages. A page is kept whole when all its rows fall
    in the window; otherwise only its rows in the window are kept. A row_limit block follows
    every item whose rows are not all shown.
    """
    filters = dict(filters or {})
    unknown = sorted(set(filters) - FILTERS)
    if unknown:
        raise ReportError(f"unsupported filter: {', '.join(unknown)}")
    if (
        isinstance(row_offset, bool)
        or not isinstance(row_offset, int)
        or not 0 <= row_offset <= MAX_ROW_OFFSET
    ):
        raise ReportError(f"row offset must be a whole number from 0 to {MAX_ROW_OFFSET}")
    try:
        language = resolve_project_language(load_project(slug, base=root).language)
    except ProjectError as exc:
        raise ReportError("project is not available") from exc
    ids = _resolve_items(items, phase)
    server = MCPServer("drystone-report")
    register_reading_tools(server, slug, root)
    # This cache belongs to one report reader and therefore to its saved snapshot.
    # Shared with the highlights of the same report: each item is computed once per report.
    page_cache: dict[tuple[str, str, str], dict] = {} if cache is None else cache
    parsed: list[ReportBlock | ReadableBlock] = []
    started = time.monotonic()
    for item_id in ids:
        title = get_item_title(item_id, language)
        parsed.extend(parse_blocks([{"type": "title", "text": f"{item_id} {title}"}]))
        key = (item_id, language, repr(sorted(filters.items())))
        captured = page_cache.setdefault(key, {})
        first = await _page(server, item_id, 1, filters, captured)
        if first.total > REPORT_PAGE_BUDGET:
            raise ReportError(
                engine_text("report.error.page_budget", language, pages=REPORT_PAGE_BUDGET)
            )
        pages = [first]
        if progress:
            await progress(1, first.total)
        for number in range(2, first.total + 1):
            if time.monotonic() - started > REPORT_SECONDS_BUDGET:
                raise ReportError(engine_text("report.error.time_budget", language))
            pages.append(await _page(server, item_id, number, filters, captured))
            if progress:
                await progress(number, first.total)
        if row_offset == 0:
            # Tables describe the whole item, so a later row window does not repeat them.
            parsed.extend(readable_blocks(item_id, captured.get("facts", {}), language))
        parsed.extend(parse_blocks(_capped_blocks(item_id, pages, row_offset)))
    return tuple(parsed)


_EVIDENCE_TOKEN = re.compile(r"\[\[evidence:[^\]\n]+\]\]")


@dataclass(frozen=True)
class ItemRead:
    """What one item's pages were read from: its facts and the evidence its pages cite."""

    facts: Mapping[str, object]
    citations: tuple[str, ...]


async def read_items(
    slug: str,
    root: Path,
    *,
    items: Sequence[str],
    filters: Mapping[str, object] | None = None,
    cache: dict | None = None,
) -> dict[str, ItemRead]:
    """Read every page of each item once, as the item data does, for the report's highlights.

    Nothing is written. The facts are the ones the first page read captured; the citations are
    the evidence references the pages' footers give, each once, in page order.
    """
    filters = dict(filters or {})
    unknown = sorted(set(filters) - FILTERS)
    if unknown:
        raise ReportError(f"unsupported filter: {', '.join(unknown)}")
    try:
        language = resolve_project_language(load_project(slug, base=root).language)
    except ProjectError as exc:
        raise ReportError("project is not available") from exc
    server = MCPServer("drystone-report")
    register_reading_tools(server, slug, root)
    started = time.monotonic()
    page_cache: dict[tuple[str, str, str], dict] = {} if cache is None else cache
    reads: dict[str, ItemRead] = {}
    for item_id in items:
        key = (item_id, language, repr(sorted(filters.items())))
        captured = page_cache.setdefault(key, {})
        try:
            first = await _page(server, item_id, 1, filters, captured)
        except ReportError:
            # An item whose page cannot be read has no facts: it gives no highlight.
            reads[item_id] = ItemRead({}, ())
            continue
        if first.total > REPORT_PAGE_BUDGET:
            raise ReportError(
                engine_text("report.error.page_budget", language, pages=REPORT_PAGE_BUDGET)
            )
        pages = [first]
        for number in range(2, first.total + 1):
            if time.monotonic() - started > REPORT_SECONDS_BUDGET:
                raise ReportError("the report took too long to read; narrow the scope")
            pages.append(await _page(server, item_id, number, filters, captured))
        cited = dict.fromkeys(
            token for page in pages for token in _EVIDENCE_TOKEN.findall(page.footer)
        )
        reads[item_id] = ItemRead(captured.get("facts", {}), tuple(cited))
    return reads


def readable_blocks(
    item_id: str, facts: Mapping[str, object], language: ProjectLanguage
) -> tuple[ReadableBlock, ...]:
    """Drystone's readable tables for one item, from the facts its page was read from.

    An item with nothing to tabulate gets a note that points to its full item data.
    """
    try:
        tables = readable_tables(item_id, facts, language, ROW_CAP)
    except PrivacyLeakError:
        tables = ()
    if not tables:
        return (ReadableNoteBlock(type="readable_note", item=item_id),)
    return tuple(
        ReadableTableBlock(
            type="readable_table",
            item=item_id,
            caption=table.caption,
            headers=table.headers,
            rows=table.rows,
            total=table.total,
        )
        for table in tables
    )


def _capped_blocks(item_id: str, pages: Sequence["_Page"], row_offset: int) -> list[dict]:
    """The item_data blocks of one item inside the row window, then its row_limit notice."""
    total_rows = sum(len(page.rows) for page in pages)
    if row_offset and row_offset >= total_rows:
        raise ReportError(f"item {item_id} has no rows at offset {row_offset}")
    window_end = row_offset + ROW_CAP
    blocks: list[dict] = []
    seen = 0
    for page in pages:
        low = max(row_offset - seen, 0)
        high = min(window_end - seen, len(page.rows))
        seen += len(page.rows)
        keep = page.rows[low:high] if high > low else ()
        if total_rows and not keep:
            continue
        whole = low == 0 and high == len(page.rows)
        text = page.text if whole else "\n".join([page.heading, *keep]) + page.footer
        blocks.append(
            {
                "type": "item_data",
                "item": item_id,
                "page": page.number,
                "pages": max(page.total, pages[0].total),
                "text": text,
            }
        )
    shown = min(max(total_rows - row_offset, 0), ROW_CAP)
    if total_rows and (shown < total_rows or row_offset):
        blocks.append(
            {
                "type": "row_limit",
                "item": item_id,
                "shown": shown,
                "total": total_rows,
                "start": row_offset + 1,
            }
        )
    return blocks


def _resolve_items(items: Sequence[str] | None, phase: str | None) -> list[str]:
    if (items is None) == (phase is None):
        raise ReportError("request either a list of item ids or one phase, not both or neither")
    if phase is not None:
        try:
            return [item.id for item in get_phase(phase).items]
        except CatalogError as exc:
            raise ReportError(str(exc)) from exc
    if not items:
        raise ReportError("request at least one item id")
    resolved = []
    for item_id in items:
        if not isinstance(item_id, str) or not _ITEM_ID.fullmatch(item_id):
            raise ReportError(f"not an item id with an item page: {str(item_id)[:60]}")
        try:
            get_item_title(item_id, "en")
        except (CatalogError, KeyError, ValueError) as exc:
            raise ReportError(f"unknown item: {item_id}") from exc
        resolved.append(item_id)
    return resolved


class _Page(NamedTuple):
    number: int
    total: int  # the page count the item page states
    text: str  # the page as the item page states it, wrapper removed
    heading: str  # the first line of the item page content
    rows: tuple[str, ...]  # the other non-empty content lines, in order
    footer: str  # citation lines after the wrapper


async def _page(
    server: MCPServer,
    item_id: str,
    number: int,
    filters: Mapping[str, object],
    captured: dict | None = None,
) -> _Page:
    if captured is not None and "pages" in captured:
        text = render_report_cached_page(captured, number)
        failed = False
    else:
        token = _REPORT_PAGE_CAPTURE.set(captured)
        try:
            # A report is a local deliverable and keeps names: read the item in detail mode.
            result = await server.call_tool(
                "phase_facts", {"item_id": item_id, "page": number, **filters, "detail": True}
            )
        finally:
            _REPORT_PAGE_CAPTURE.reset(token)
        content = result.content if hasattr(result, "content") else result[0]
        text = "".join(part.text for part in content if isinstance(part, TextContent))
        # The long-read line is a paging hint for chat readers, not item content.
        text = _LONG_READ_NOTICE.sub("", text)
        failed = getattr(result, "is_error", False)
    if failed or not text:
        raise ReportError(f"item {item_id} page {number} could not be read")
    total = 1
    header = _split_header(text)
    if header:
        total, text = header
        if total > MAX_PAGES:
            raise ReportError(f"item {item_id} has more than {MAX_PAGES} pages")
    body, footer = _unwrap(text, item_id, number)
    heading, *lines = body.split("\n")
    rows = tuple(line for line in lines if line)
    return _Page(number, total, body + footer, heading, rows, footer)


def _split_header(text: str) -> tuple[int, str] | None:
    """The page total and the text after the header, or None when there is no header."""
    for pattern, total_first in _PAGE_HEADERS:
        match = pattern.match(text)
        if match:
            return int(match[1 if total_first else 2]), text[match.end() :]
    return None


def _unwrap(text: str, item_id: str, number: int) -> tuple[str, str]:
    opening = _OPEN.match(text)
    if opening is None:
        raise ReportError(f"item {item_id} page {number} has no recognised wrapper")
    close = f'\n</drystone-untrusted nonce="{opening[1]}">'
    body, found, footer = text[opening.end() :].partition(close)
    if not found:
        raise ReportError(f"item {item_id} page {number} has no recognised wrapper")
    return body, footer
