"""Validation of agent comments before a report is stored.

Rules, applied to every `item_comment` block (the length cap of 600 characters is enforced
by the block model itself):

1. CITATIONS REQUIRED. A comment with no citation is rejected.
2. CITATIONS MUST RESOLVE. Each citation must be one of:
   - an evidence reference of the current snapshot, written `[[evidence:SNAP/KEY@REGION]]`
     or bare `SNAP/KEY@REGION`, that is in the set the scribe accepts
     (`current_snapshot_citations`);
   - the 32-hex id of an active (not retracted) logbook entry;
   - a finding id `H-<n>` tracked in the logbook.
   Anything else, including free text, an invented key or an unknown id, rejects the whole
   report with an error that names the citation.
3. NO TABLE OF FIGURES. A line is "figure-like" when it has two or more pipe characters, or
   when at least half of its non-space characters are digits, pipes or number punctuation
   (`. , ; : % / + - =`) and it holds at least one digit. A comment with
   `MAX_FIGURE_LINES` (3) or more figure-like lines is rejected as a table.
4. FIGURES COME FROM THE DATA (warning only). Every number in the comment text must appear
   in the item's data pages (the `item_data` blocks of its section, and the section title)
   or in the text of its citations (the cited evidence entry, or the cited logbook entry).
   A number that appears nowhere is reported as a warning naming it; the comment is kept.
   Numbers are compared as digit groups after removing thousands separators.

Missing comments are reported by `missing_comment_warnings`; they never block.
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path

from drystone.logbook.citations import SnapshotCitation, read_citation_text
from drystone.logbook.store import LogbookView, read_logbook
from drystone.mcp.scribe.context import current_snapshot_citations
from drystone.privacy.account_aliases import resolve_citation_input
from drystone.project.store import ProjectError, project_dir

from .blocks import (
    CountersBlock,
    ExecutiveSummaryBlock,
    ItemCommentBlock,
    ItemDataBlock,
    NoteBlock,
    ReportBlock,
    ReportError,
    SummaryFindingsBlock,
    TitleBlock,
)

MAX_FIGURE_LINES = 3
_WRAPPED = re.compile(r"\[\[evidence:(.+)\]\]")
_BARE = re.compile(r"[A-Za-z0-9_.-]+/[a-z0-9_/-]+@[a-z0-9-]+")
_ENTRY_ID = re.compile(r"[0-9a-f]{32}")
_FINDING_ID = re.compile(r"H-[1-9][0-9]*")
_NUMBER = re.compile(r"\d+(?:[.,]\d+)*")
_FIGURE_CHARS = set("0123456789|.,;:%/+-=")


def validate_comments(
    blocks: Sequence[ReportBlock], slug: str, root: Path, *, known: str = ""
) -> tuple[str, ...]:
    """Reject invalid comments with ReportError; return warnings for foreign numbers."""
    comments = [(i, b) for i, b in enumerate(blocks) if isinstance(b, ItemCommentBlock)]
    if not comments:
        return ()
    try:
        directory = project_dir(slug, base=root)
    except ProjectError as exc:
        raise ReportError("project is not available") from exc
    current = current_snapshot_citations(directory)
    view = read_logbook(directory)
    warnings: list[str] = []
    for index, block in comments:
        if not block.citations:
            raise ReportError("an agent comment must cite evidence; this one has no citation")
        cited_text = [_resolve(c, directory, current, view) for c in block.citations]
        if _figure_lines(block.text) >= MAX_FIGURE_LINES:
            raise ReportError("an agent comment must not carry a table of figures")
        allowed = _numbers(
            _section_text(blocks, index)
            + "\n"
            + "\n".join(cited_text)
            + "\n"
            + _counts_text(blocks)
            + "\n"
            + known
        )
        foreign = [n for n in dict.fromkeys(_numbers_list(block.text)) if n not in allowed]
        warnings.extend(f"{FOREIGN_COMMENT}{n}" for n in foreign)
    return tuple(warnings)


def free_block_warnings(
    blocks: Sequence[ReportBlock],
    free: Sequence[ReportBlock],
    *,
    whole: frozenset[int] = frozenset(),
    known: str = "",
) -> tuple[str, ...]:
    """Warn about numbers in the agent's free blocks that the item data does not contain.

    A block in `whole` (a conclusion of one phase) is checked against all the report's data,
    like the general conclusion, not against the title of its phase block.
    """
    chosen = {id(block) for block in free}
    everything = "\n".join(_data_text(block) for block in blocks)
    warnings: list[str] = []
    for index, block in enumerate(blocks):
        if id(block) not in chosen:
            continue
        in_section = (
            any(isinstance(b, TitleBlock) for b in blocks[:index]) and id(block) not in whole
        )
        allowed = _numbers(
            (_section_text(blocks, index) if in_section else everything)
            + "\n"
            + _counts_text(blocks)
            + "\n"
            + known
        )
        foreign = [n for n in dict.fromkeys(_numbers_list(_free_text(block))) if n not in allowed]
        warnings.extend(f"{FOREIGN_FREE}{n}" for n in foreign)
    return tuple(warnings)


FOREIGN_COMMENT = (
    "agent comment contains a number not found in the item data, its citations, "
    "the report counts or the saved status: "
)
FOREIGN_FREE = (
    "agent text contains a number not found in the item data, the report counts "
    "or the saved status: "
)


def _free_text(block: ReportBlock) -> str:
    if isinstance(block, ExecutiveSummaryBlock):
        parts = [block.assessment, *(finding.text for finding in block.findings)]
        return "\n".join([*parts, block.recommendations or "", block.closing])
    items = getattr(block, "items", None)
    return "\n".join(items) if items is not None else getattr(block, "text", "")


def _counts_text(blocks: Sequence[ReportBlock]) -> str:
    """Counts the report states itself: phase and collection counters, notes and item sections.

    Accepted in any comment or free text: they come from the saved status of the phase and of
    the collection, not from an item page, so a correct count is not a foreign number.
    """
    parts = [_data_text(block) for block in blocks if isinstance(block, (CountersBlock, NoteBlock))]
    parts.append(str(len(_sections(blocks))))
    return "\n".join(parts)


def _data_text(block: ReportBlock) -> str:
    if isinstance(block, (ItemDataBlock, TitleBlock)):
        return block.text
    if isinstance(block, SummaryFindingsBlock):
        return "\n".join(f"{item.title} {item.severity}" for item in block.items)
    if isinstance(block, CountersBlock):
        return " ".join(str(counter.count) for counter in block.items)
    if isinstance(block, NoteBlock):
        return str(block.count)
    return ""


def missing_comment_warnings(blocks: Sequence[ReportBlock]) -> tuple[str, ...]:
    """One warning per item section that holds data but no agent comment. Never blocks."""
    warnings = []
    for title, content in _sections(blocks):
        has_data = any(isinstance(b, (ItemDataBlock, CountersBlock)) for b in content)
        if has_data and not any(isinstance(b, ItemCommentBlock) for b in content):
            warnings.append(f"item has no agent comment: {title}")
    return tuple(warnings)


def _sections(blocks: Sequence[ReportBlock]) -> list[tuple[str, list[ReportBlock]]]:
    sections: list[tuple[str, list[ReportBlock]]] = []
    for block in blocks:
        if isinstance(block, TitleBlock):
            sections.append((block.text, []))
        elif sections:
            sections[-1][1].append(block)
    return sections


def _section_text(blocks: Sequence[ReportBlock], index: int) -> str:
    start = max((i for i, b in enumerate(blocks[:index]) if isinstance(b, TitleBlock)), default=-1)
    parts = []
    for block in blocks[start + 1 :]:
        if isinstance(block, TitleBlock):
            break
        if isinstance(block, (ItemDataBlock, SummaryFindingsBlock, CountersBlock, NoteBlock)):
            parts.append(_data_text(block))
    if start >= 0:
        parts.append(blocks[start].text)  # type: ignore[union-attr]
    return "\n".join(parts)


def _resolve(citation: str, directory: Path, current: frozenset[str], view: LogbookView) -> str:
    """Return the text a citation stands for, or reject it naming the citation."""
    text = resolve_citation_input(citation.strip(), directory)
    wrapped = _WRAPPED.fullmatch(text)
    reference = wrapped[1] if wrapped else text
    if wrapped or _BARE.fullmatch(text):
        token = f"[[evidence:{reference}]]"
        if token in current:
            snapshot, rest = reference.split("/", 1)
            key, region = rest.rsplit("@", 1)
            return read_citation_text(
                directory, SnapshotCitation(snapshot=snapshot, key=key, region=region)
            )
        raise ReportError(f"comment cites evidence that is not in the current snapshot: {citation}")
    if _ENTRY_ID.fullmatch(text):
        row = view.by_id(text)
        if row is not None and not row.retracted:
            return json.dumps(row.entry.model_dump(mode="json"), default=str)
        raise ReportError(f"comment cites a logbook entry that does not exist: {citation}")
    if _FINDING_ID.fullmatch(text):
        state = view.findings().get(text)
        if state is not None:
            return json.dumps(
                (state.accepted or state.proposal).model_dump(mode="json"), default=str
            )
        raise ReportError(f"comment cites a finding that does not exist: {citation}")
    raise ReportError(f"comment citation is not an evidence key or a logbook id: {citation}")


def _figure_lines(text: str) -> int:
    count = 0
    for line in text.splitlines():
        solid = [c for c in line if not c.isspace()]
        if not solid or not any(c.isdigit() for c in solid):
            continue
        figures = sum(c in _FIGURE_CHARS for c in solid)
        if line.count("|") >= 2 or figures * 2 >= len(solid):
            count += 1
    return count


def _numbers_list(text: str) -> list[str]:
    return [m.replace(",", "").replace(".", "") for m in _NUMBER.findall(text)]


def _numbers(text: str) -> set[str]:
    found = set(_numbers_list(text))
    # Also accept every digit group on its own, so 1,234.5 in the data covers 1 and 234.
    found.update(re.findall(r"\d+", text))
    return found
