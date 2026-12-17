"""Highlights: the notable facts of a report's scope, computed by Drystone with their evidence.

A highlight is one row of a readable table whose cell is a danger or warning pill (the most
severe pill of the row), one fact the readable views do not show as a pill (access keys active
on a user with no console password, item 4.2), or one accepted finding of the scope (or a
provisional proposal when the request asks for them). Its evidence is the item's cited evidence
references, or the finding's own id. The assistant chooses up to five highlights for the
executive summary and words them; it never writes a highlight, its severity or its evidence.
"""

import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from drystone.facts.iam.inactivity import DEFAULT_INACTIVITY_DAYS
from drystone.mcp.i18n import engine_text
from drystone.privacy.gate import PrivacyLeakError
from drystone.project.models import ProjectLanguage
from drystone.report.blocks import ReadableTableBlock, ToneCell
from drystone.report.findings import FindingRow
from drystone.report.readable import _text
from drystone.report.views_identity import IDENTITIES_FACT

# The severity of a pill tone, on the findings scale, so that highlights order with findings.
SEVERITY_BY_TONE = {"danger": "high", "warning": "medium"}
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_KEYS_ITEM = "4.2"
_CREDENTIAL_ITEM = "4.6"
_UNUSED_ITEM = "4.7"
_EVIDENCE = re.compile(r"\[\[evidence:[^/\]]+/([a-z0-9_/-]+)@[a-z0-9-]+\]\]")


@dataclass(frozen=True)
class Highlight:
    id: str  # stable within the scope: "4.6-1" for an item, "F-H-1" for a finding
    item: str | None
    severity: str  # the findings scale: critical, high, medium, low or info
    text: str  # Drystone's short text, localized and masked like page text
    citations: tuple[str, ...]  # evidence references of the item, or the finding's H-n id
    proposal: bool = False  # a provisional proposal: a main finding must name it if medium+


def _masked(text: str) -> str | None:
    """The text masked like page text; None when it cannot be shown safely, so no highlight."""
    try:
        return _text(text)
    except PrivacyLeakError:
        return None


def short_citation(citation: str) -> str:
    """An evidence reference as its short key, the form the Sources line uses; others as written."""
    match = _EVIDENCE.fullmatch(citation)
    return match[1] if match else citation


def rank(severity: str) -> int:
    """The order of a severity; an unknown one ranks below info."""
    return _RANK.get(severity.strip().lower(), -1)


def item_highlights(
    item_id: str,
    tables: Sequence[ReadableTableBlock],
    facts: Mapping[str, Any],
    citations: Sequence[str],
    language: ProjectLanguage,
) -> list[Highlight]:
    """The highlights of one item: its toned table rows, then the key facts it reads.

    An item with no evidence citation gives no highlight: a point must cite its evidence.
    """
    if not citations:
        return []
    found: list[tuple[str, str]] = []  # (severity, text) in the item's own order
    for table in tables:
        for row in table.rows:
            toned = [
                (cell, column)
                for column, cell in enumerate(row)
                if isinstance(cell, ToneCell) and cell.tone in SEVERITY_BY_TONE
            ]
            if not toned:
                continue
            cell, column = max(toned, key=lambda pair: rank(SEVERITY_BY_TONE[pair[0].tone]))
            text = _toned_text(item_id, row, table, cell, column, language)
            if (shown := _masked(text)) is not None:
                found.append((SEVERITY_BY_TONE[cell.tone], shown))
    if item_id == _KEYS_ITEM:
        found.extend(_keys_without_console(facts, language))
    return [
        Highlight(
            id=f"{item_id}-{number}",
            item=item_id,
            severity=severity,
            text=text,
            citations=tuple(citations),
        )
        for number, (severity, text) in enumerate(found, start=1)
    ]


def _toned_text(
    item_id: str,
    row: Sequence[object],
    table: ReadableTableBlock,
    cell: ToneCell,
    column: int,
    language: ProjectLanguage,
) -> str:
    """The identity and the value a toned row states, in the report language.

    Items 4.2, 4.6 and 4.7 name the identity and its value (days, threshold); any other item
    keeps its row name, column and cell text.
    """
    name = _cell_text(row[0])
    if item_id == _KEYS_ITEM and cell.tone == "danger":
        return engine_text("report.highlight.admin_no_mfa", language, name=name)
    if item_id == _CREDENTIAL_ITEM:
        return engine_text(
            "report.highlight.credential_age",
            language,
            name=name,
            credential=_cell_text(row[1]),
            days=_cell_text(row[4]),
            threshold=DEFAULT_INACTIVITY_DAYS,
        )
    if item_id == _UNUSED_ITEM:
        return engine_text(
            "report.highlight.unused",
            language,
            name=name,
            days=_cell_text(row[4]),
            threshold=DEFAULT_INACTIVITY_DAYS,
        )
    return f"{item_id} · {name} · {table.headers[column]}: {cell.text}"


def _cell_text(cell: object) -> str:
    return cell.text if isinstance(cell, ToneCell) else str(cell)


def _keys_without_console(
    facts: Mapping[str, Any], language: ProjectLanguage
) -> list[tuple[str, str]]:
    """Active access keys on a user without a console password: a warning, not a pill."""
    identities = facts.get(IDENTITIES_FACT)
    users = identities.get("users") if isinstance(identities, Mapping) else None
    if not isinstance(users, list):
        return []
    found = []
    for user in users:
        if not isinstance(user, Mapping):
            continue
        password = user.get("password")
        if not isinstance(password, Mapping) or password.get("enabled") is not False:
            continue
        count = _active_keys(user.get("access_key_slots"))
        name = user.get("name")
        shown_name = _masked(name) if isinstance(name, str) else None
        if count and shown_name is not None:
            text = engine_text(
                "report.highlight.active_keys", language, name=shown_name, count=count
            )
            if (shown := _masked(text)) is not None:
                found.append(("medium", shown))
    return found


def _active_keys(slots: object) -> int:
    """The number of active key slots; zero when any slot's state is unknown."""
    if not isinstance(slots, Mapping) or not slots:
        return 0
    flags = [slot.get("active") if isinstance(slot, Mapping) else None for slot in slots.values()]
    if not all(isinstance(flag, bool) for flag in flags):
        return 0
    return sum(flags)


def finding_highlights(rows: Sequence[FindingRow]) -> list[Highlight]:
    """One highlight per finding row of the scope; the row's own id is its evidence."""
    findings = [row for row in rows if row.kind == "finding" and row.ref]
    found = []
    for row in findings:
        text = _masked(f"{row.item_id} · {row.item.title}")
        if text is not None:
            found.append((row, text))
    return [
        Highlight(
            id=f"F-H-{number}",
            item=row.item_id,
            severity=row.item.severity,
            text=text,
            citations=(row.ref or "",),
            proposal=row.provisional,
        )
        for number, (row, text) in enumerate(found, start=1)
    ]


def ordered(highlights: Sequence[Highlight]) -> tuple[Highlight, ...]:
    """Most severe first; ties keep the scope order (items in order, then findings)."""
    return tuple(sorted(highlights, key=lambda highlight: -rank(highlight.severity)))


def risk_level(highlights: Sequence[Highlight]) -> str:
    """The scope's risk level, from its most severe highlight: critical or high is high, medium
    is moderate, and anything else, or no highlight at all, is low."""
    top = max((rank(highlight.severity) for highlight in highlights), default=-1)
    if top >= rank("high"):
        return "high"
    if top == rank("medium"):
        return "moderate"
    return "low"


_RISK_EN = re.compile(r"\b(low|moderate|high)[ -]+risk\b")
_RISK_ES = re.compile(r"\b(bajo|moderado|alto)\s+riesgo\b|\briesgo\s+(bajo|moderado|alto)\b")
_LEVEL_OF = {
    "low": "low",
    "moderate": "moderate",
    "high": "high",
    "bajo": "low",
    "moderado": "moderate",
    "alto": "high",
}


def named_risk_levels(text: str) -> set[str]:
    """The risk levels a text names, in English or Spanish; case and accents do not matter."""
    folded = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    words = [match[1] for match in _RISK_EN.finditer(folded)]
    words += [match[1] or match[2] for match in _RISK_ES.finditer(folded)]
    return {_LEVEL_OF[word] for word in words}
