"""Assemble accepted phase conclusions without entrusting headings or evidence to a model."""

from __future__ import annotations

import json
import re
from pathlib import Path

from drystone.ai.safety import mask_credentials
from drystone.core.evidence import _thaw_json
from drystone.logbook.citations import (
    ArtefactCitation,
    SnapshotCitation,
    _read_regular,
    read_snapshot_entry,
)
from drystone.logbook.models import Finding, ItemReviewed
from drystone.logbook.store import append, read_logbook
from drystone.phases.loader import get_phase

from . import read_analysis, write_analysis_document


def _safe(text: str) -> str:
    return mask_credentials(text)[0]


def _fence(text: str) -> str:
    longest = max((len(match.group()) for match in re.finditer(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}text\n{text}\n{ticks}\n"


def _evidence(project_dir: Path, citations) -> str:
    blocks = []
    for citation in citations:
        if isinstance(citation, SnapshotCitation):
            entry = read_snapshot_entry(project_dir, citation)
            if entry is None:
                continue
            raw = json.dumps(_thaw_json(entry.data), ensure_ascii=False, indent=2)
            reference = f"[[evidence:{citation.snapshot}/{citation.key}@{citation.region}]]"
        elif isinstance(citation, ArtefactCitation):
            try:
                raw = _read_regular(project_dir, tuple(citation.path.split("/"))).decode("utf-8")
            except (OSError, UnicodeError):
                continue
            reference = f"[[file:{citation.path}]]"
        else:
            continue
        blocks.append(f"{reference}\n\n{_fence(_safe(raw))}")
    return "\n".join(blocks)


def _parts(markdown: str) -> dict[str, str]:
    matches = []
    fence_char = None
    fence_len = 0
    offset = 0
    for line in markdown.splitlines(keepends=True):
        fence = re.match(r"^\s{0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            marker = fence.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif (
                marker[0] == fence_char and len(marker) >= fence_len and not fence.group(2).strip()
            ):
                fence_char = None
        elif fence_char is None:
            heading = re.fullmatch(r"## (\d+\.\d+\s[^\n]*|Findings)\r?\n?", line)
            if heading:
                key = heading.group(1).split(" ", 1)[0]
                matches.append((offset, key))
        offset += len(line)
    return {
        key: markdown[start : matches[index + 1][0]]
        if index + 1 < len(matches)
        else markdown[start:]
        for index, (start, key) in enumerate(matches)
    }


def write_section(project_dir: Path, phase_id: str, item_id: str, *, draft_text: str | None = None):
    """Write an accepted point and a fixed findings tail, then record its version."""
    phase = get_phase(phase_id)
    item = next((point for point in phase.items if point.id == item_id), None)
    if item is None:
        raise ValueError("item is not in this phase")
    view = read_logbook(project_dir)
    accepted = [
        current.entry
        for current in view.current
        if not current.retracted
        and isinstance(current.entry, (ItemReviewed, Finding))
        and current.entry.phase_id == phase_id
        and current.entry.item_id == item_id
    ]
    if not accepted:
        raise ValueError("point has no accepted conclusion")
    citations = tuple(dict.fromkeys(c for entry in accepted for c in entry.citations))
    evidence = _evidence(project_dir, citations)
    prose = (
        _safe(draft_text.strip())
        if draft_text and draft_text.strip()
        else "Analysis prose pending."
    )
    # Prose cannot introduce headings or fences that alter Drystone's structure.
    prose = re.sub(r"(?m)^([ \t]{0,3})(`{3,}|~{3,})", r"\1[neutralized fence] \2", prose)
    prose = re.sub(r"(?m)^#{1,6} ", "\\# ", prose)
    section = f"## {item.id} {item.title}\n\n{prose}\n\nRaw evidence:\n\n{evidence}\n"
    previous = read_analysis(project_dir, phase_id)
    parts = _parts(previous.markdown) if previous else {}
    parts[item_id] = section
    findings = [
        current.entry
        for current in view.current
        if not current.retracted
        and isinstance(current.entry, Finding)
        and current.entry.phase_id == phase_id
        and current.entry.verification != "withdrawn"
    ]
    tail = "## Findings\n\n"
    if not findings:
        tail += "No accepted findings.\n"
    for finding in findings:
        tail += (
            f"### {_safe(finding.title)}\n\n"
            f"Severity: {finding.severity}; verification: {finding.verification}.\n\n"
            f"Raw excerpt:\n\n{_fence(_safe(finding.raw_excerpt or ''))}\n"
        )
    ordered = [parts[point.id].rstrip() for point in phase.items if point.id in parts]
    markdown = f"# Analysis — {phase_id}\n\n" + "\n\n".join([*ordered, tail.rstrip()]) + "\n"
    version = write_analysis_document(project_dir, phase_id, markdown, item_id=item_id)
    append(
        project_dir,
        {
            "type": "analysis_updated",
            "text": f"Analysis updated for {item_id}",
            "file_path": f"analysis/{phase_id}.md",
            "phase_id": phase_id,
            "item_id": item_id,
            "version_id": version.version_id,
            "source_entry_ids": [entry.id for entry in accepted],
            "findings_source_entry_ids": [entry.id for entry in findings],
            "prose_pending": not bool(draft_text and draft_text.strip()),
        },
    )
    return version
