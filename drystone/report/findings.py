"""Findings block built from the logbook, never from model text.

Included by default: findings the auditor accepted (marked "to revalidate" while the logbook
waits for a revalidation; with the severity the auditor set, which
is the last edit when there is one) and confirmed judgements (hypotheses marked confirmed,
and item conclusions the auditor recorded).
Only on request: provisional proposals (`include_proposals`), and open hypotheses, leads and
client questions (`include_unconfirmed`); each carries a label naming its kind. Leads and
client questions have no item in the logbook, so they are not filtered by item.
Discarded proposals, retracted entries and refuted hypotheses never appear.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

from drystone.logbook.models import ClientRequest, Hypothesis, ItemReviewed, Lead
from drystone.logbook.store import LogbookView, read_logbook
from drystone.mcp.i18n import engine_text
from drystone.project.models import resolve_project_language
from drystone.project.store import ProjectError, load_project, project_dir

from .blocks import FindingItem, FindingsBlock, ReportError

_TITLE = 300
_TEXT = 4000


class FindingRow(NamedTuple):
    """One row of the findings, with the item it belongs to (None for leads and questions).

    kind is "finding" for accepted findings and provisional proposals, and one of
    "judgement", "hypothesis", "lead" or "client_question" for the other rows. ref is the
    finding id (H-n) of a "finding" row, which the logbook tracks. provisional is True for a
    provisional proposal, which a main finding of the executive summary must name when medium
    severity or higher.
    """

    item_id: str | None
    kind: str
    item: FindingItem
    ref: str | None = None
    provisional: bool = False


def findings_block(
    slug: str,
    root: Path,
    *,
    items: Sequence[str],
    include_proposals: bool = False,
    include_unconfirmed: bool = False,
) -> FindingsBlock:
    if not items:
        raise ReportError("request at least one item id")
    try:
        language = resolve_project_language(load_project(slug, base=root).language)
        view = read_logbook(project_dir(slug, base=root))
    except ProjectError as exc:
        raise ReportError("project is not available") from exc
    rows = finding_rows(
        view,
        language,
        items=items,
        include_proposals=include_proposals,
        include_unconfirmed=include_unconfirmed,
    )
    return FindingsBlock(type="findings", items=tuple(row.item for row in rows))


def finding_rows(
    view: LogbookView,
    language: str,
    *,
    items: Sequence[str],
    include_proposals: bool = False,
    include_unconfirmed: bool = False,
) -> tuple[FindingRow, ...]:
    wanted = set(items)
    rows: list[FindingRow] = []

    def label(key: str) -> str:
        return engine_text(f"report.finding.{key}", language)

    def add(
        item_id: str | None,
        kind: str,
        title: str,
        severity: str,
        status: str,
        text: str,
        ref: str | None = None,
        provisional: bool = False,
    ):
        title = " ".join(title.split())[:_TITLE] or "-"
        item = FindingItem(
            title=title, severity=severity, status=status, text=(text.strip() or title)[:_TEXT]
        )
        rows.append(FindingRow(item_id, kind, item, ref, provisional))

    for ref, state in view.findings().items():
        if state.discard is not None or state.proposal.item_id not in wanted:
            continue
        if state.accepted is not None:
            finding, edit = state.accepted, state.last_edit
            add(
                state.proposal.item_id,
                "finding",
                (edit.title if edit and edit.title else finding.title),
                (edit.severity if edit and edit.severity else finding.severity),
                f"{label('accepted')} · {label('to_revalidate')}"
                if state.needs_revalidation
                else label("accepted"),
                (edit.description if edit and edit.description else finding.description),
                ref=ref,
            )
        elif include_proposals:
            proposal = state.proposal
            add(
                proposal.item_id,
                "finding",
                proposal.title,
                proposal.severity,
                label("provisional"),
                proposal.description,
                ref=ref,
                provisional=True,
            )

    n_a = label("not_applicable")
    for row in view.current:
        entry = row.entry
        if row.retracted:
            continue
        if isinstance(entry, Hypothesis) and entry.item_id in wanted:
            if entry.status == "confirmed":
                add(
                    entry.item_id,
                    "judgement",
                    entry.statement,
                    n_a,
                    label("judgement"),
                    entry.statement,
                )
            elif entry.status == "open" and include_unconfirmed:
                add(
                    entry.item_id,
                    "hypothesis",
                    entry.statement,
                    n_a,
                    label("hypothesis"),
                    entry.unconfirmed or entry.statement,
                )
        elif isinstance(entry, ItemReviewed) and entry.item_id in wanted and entry.conclusion:
            add(
                entry.item_id,
                "judgement",
                f"{entry.item_id}",
                n_a,
                label("judgement"),
                entry.conclusion,
            )
        elif include_unconfirmed and isinstance(entry, Lead):
            add(None, "lead", entry.text, n_a, label("lead"), entry.text)
        elif (
            include_unconfirmed
            and isinstance(entry, ClientRequest)
            and entry.id in view.client_questions()
            and view.client_questions()[entry.id].is_open
        ):
            add(
                None,
                "client_question",
                entry.question,
                n_a,
                label("client_question"),
                entry.why or entry.question,
            )
    return tuple(rows)
