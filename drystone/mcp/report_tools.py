"""MCP tools that create and list on-demand reports.

The model gets back a short summary only (path inside the project, counts, warnings,
errors), never the rows or the HTML. There is no tool to edit or delete a report.
"""

import asyncio
import os
from pathlib import Path
from typing import Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from pydantic import BaseModel, ConfigDict, Field

from drystone.ai.safety import CredentialLeakError
from drystone.brand import sanitize_text
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _current_names, _withhold_rendered_names
from drystone.privacy.gate import PrivacyLeakError, model_gate
from drystone.privacy.redact import Redactor
from drystone.project.store import project_dir
from drystone.report.blocks import ReportError
from drystone.report.highlights import risk_level, short_citation
from drystone.report.service import (
    create_report,
    list_reports_async,
    localize_warning,
    project_language,
    scope_highlights,
)
from drystone.report.store import REPORT_OPEN_DISABLED_ENV


class ReportComment(BaseModel):
    """The agent's short comment on one item of the report."""

    model_config = ConfigDict(extra="forbid")
    item: str = Field(description="Item id of the report scope, for example 5.3")
    text: str = Field(description="Short interpretation; never restate or change figures")
    citations: list[str] = Field(
        description="Evidence references of the current snapshot, logbook entry ids or H-n ids"
    )


class FreeBlock(BaseModel):
    """A free block written by the agent: the executive summary, paragraph, notice, limits
    or evidence."""

    model_config = ConfigDict(extra="forbid")
    item: str | None = Field(
        default=None,
        description="Item id to place the block in; omit for the executive summary and intro",
    )
    phase: str | None = Field(
        default=None,
        description="Phase id for the conclusion of one phase in a several-phase report; "
        "omit for the executive summary and the report intro",
    )
    block: dict[str, Any] = Field(
        description=(
            'One of {"type": "executive_summary", "assessment": "...", '
            '"findings": [{"highlights": [id, ...], "text": "..."}, ...], '
            '"recommendations": "...", "closing": "..."} (no '
            'item, no phase), {"type": "paragraph", "text"}, {"type": "notice", "level": '
            '"info"|"warning"|"limit", "text"}, {"type": "limits"|"evidence", "items": [text, ...]}'
            "; no other keys. The executive summary's main findings name the highlight ids they "
            "rest on "
            "and never name a risk level other than the one report_highlights states"
        )
    )


def _text(language: str, key: str, **values: object) -> str:
    return engine_text(f"report.tool.{key}", language, **values)


def _gated(text: str, fallback: str) -> str:
    """Whatever goes back to the model is checked and never carries an account id."""
    try:
        model_gate(text)
    except (CredentialLeakError, PrivacyLeakError):
        return fallback
    return Redactor().mask_accounts(text)


def _opening_disabled() -> bool:
    # Same rule as the opener in drystone.report.store: a non-empty value disables it.
    return bool(os.environ.get(REPORT_OPEN_DISABLED_ENV))


def register_report_tools(server: MCPServer, slug: str, root: Path) -> None:
    @server.tool(name="report_create", structured_output=False)
    async def report_create(
        title: str,
        items: list[str] | None = None,
        phase: str | None = None,
        phases: list[str] | None = None,
        all_phases: bool = False,
        filters: dict[str, Any] | None = None,
        comments: list[ReportComment] | None = None,
        free_blocks: list[FreeBlock] | None = None,
        include_findings: bool = True,
        include_proposals: bool = False,
        include_unconfirmed: bool = False,
        mask_accounts: bool = True,
        row_offset: int = 0,
        detail: Literal["summary", "full"] = "summary",
        ctx: Context = None,
    ) -> str:
        """Create an HTML report in the project's reports folder, from saved facts.

        Scope: a list of item ids (with an item page), OR one phase id, OR a list of phase ids
        (phases), OR every available phase (all_phases true). Never mix them. Optional
        filters are the phase_facts filters. Drystone builds every data block from saved facts;
        you never pass data, HTML or file paths. Add one short comment per item, citing
        evidence of the current snapshot. Every report needs one executive summary: a free
        block with no item and no phase. Free blocks are the executive summary, paragraph,
        notice, limits or evidence, with exactly these shapes (no other keys; item or phase
        go beside "block", never inside it):
        - {"type": "executive_summary", "assessment": "...",
          "findings": [{"highlights": ["<id>", ...], "text": "..."}, ...],
          "recommendations": "...", "closing": "..."}
        - {"type": "paragraph", "text": "..."}
        - {"type": "notice", "level": "info" | "warning" | "limit", "text": "..."}
        - {"type": "limits", "items": ["...", ...]}
        - {"type": "evidence", "items": ["...", ...]}
        Any other type or key, such as a table or raw HTML, rejects the whole report.
        The executive summary is shown first, before the index, in four parts: an assessment
        (at most 400 characters), then one to six main findings (each at most 140 characters,
        naming the highlight ids it rests on, kept for traceability and never shown), then
        recommendations (at most 400 characters),
        then a closing (at most 300 characters) shown after the risk level Drystone sets. The
        closing gives the overall risk judgement and how the recommended measures can reduce it,
        as in "En términos generales, se considera que el entorno presenta un nivel de riesgo
        <level>, susceptible de reducirse mediante la implementación de las medidas de
        remediación propuestas." It never says that the report is a draft or that it is not a
        compliance verdict: the header already shows the draft status. Get
        the highlight ids from report_highlights with the same scope arguments; cite nothing
        yourself. Write formal, impersonal prose in the report language, with no figures and
        no names, about what the data shows that matters most to the auditor, worded as a general
        category of what the highlights show, with no names, counts or days. Never write which
        sources, saved
        evidence or snapshot were used, or that nothing was collected: that belongs in a
        limits block. Never name a risk level other than the one report_highlights states.
        With no highlights, send only the assessment and the closing; Drystone shows its own
        sentence instead of the findings. A report without a complete summary, or with a part
        too long, is rejected with the reason. A provisional proposal of medium severity or
        higher must also be named by a main finding, or the report is rejected with its highlight
        id. In a phase or several-phase summary it replaces
        the general conclusion: send no free paragraph without item or phase there. A block
        with a phase id is that phase's conclusion and stays allowed.
        Findings: accepted ones are included by default; proposals and
        unconfirmed entries only when asked. A new request always creates a new file.
        For one phase, detail "summary" (the default) returns a short phase summary: the
        executive summary you write, then only the relevant items (a finding of
        medium severity or higher; at most 8, the rest counted), their findings and counts,
        a count of items without relevant points and a limits line. The summary reads no
        item page. Use detail "full" only when the auditor asks for every item page of the
        phase. A summary comment may add one item that is not relevant, citing data.
        Several phases or all phases always give one summary (detail "full" is refused):
        the executive summary comes on top; a block with a phase id is that phase's
        conclusion; then one block per phase, in
        phase order, each with its relevant items, counts and limits line. A summary
        comment may add one non-relevant item per phase.
        Reports always mask account ids and emails, including the audited account id.
        Credentials are always masked and text you write that holds one is rejected.
        mask_accounts is a legacy argument; false cannot disable masking.
        Each item shows at most 200 rows; a row_limit notice says how many rows are shown.
        row_offset is the first row (0-based) shown for each item: create another report with
        row_offset 200, 400, ... to read the rest. Returns only a summary: path, counts and
        warnings. Never tell the auditor a file path or ask for one: say that the report opens
        in the browser and can be reopened from the Drystone panel's "Open last report" button
        or with drystone project reports <project> --latest.
        """
        try:
            language = project_language(slug, root)
        except ReportError as exc:
            return str(exc)
        blocked = _text(language, "failed", reason="privacy gate")

        async def progress(page: int, total: int) -> None:
            if ctx is not None:
                await ctx.report_progress(page, total, f"Item pages: {page}/{total}")

        try:
            created = await create_report(
                slug,
                root,
                title=title,
                items=items,
                phase=phase,
                phases=phases,
                all_phases=all_phases,
                filters=filters,
                comments=[c.model_dump() for c in comments or ()],
                free_blocks=[b.model_dump() for b in free_blocks or ()],
                include_findings=include_findings,
                include_proposals=include_proposals,
                include_unconfirmed=include_unconfirmed,
                mask_accounts=mask_accounts,
                row_offset=row_offset,
                detail=detail,
                progress=progress,
            )
        except ReportError as exc:
            return _gated(_text(language, "failed", reason=str(exc)), blocked)
        except CredentialLeakError:
            return blocked
        blocks = ", ".join(f"{kind} {count}" for kind, count in sorted(created.counts.items()))
        lines = [
            _text(language, "created", path=created.name),
            _text(language, "reopen_only" if _opening_disabled() else "reopen", slug=slug),
            _text(language, "items", count=created.items),
            _text(language, "blocks", counts=blocks),
        ]
        if created.warnings:
            lines.append(_text(language, "warnings"))
            lines.extend(f"- {localize_warning(w, language)}" for w in created.warnings)
        return _gated("\n".join(lines), blocked)

    @server.tool(name="report_highlights", structured_output=False)
    async def report_highlights(
        items: list[str] | None = None,
        phase: str | None = None,
        phases: list[str] | None = None,
        all_phases: bool = False,
        filters: dict[str, Any] | None = None,
        include_findings: bool = True,
        include_proposals: bool = False,
        include_unconfirmed: bool = False,
    ) -> str:
        """The highlights of a report scope, to write the executive summary from. Read only.

        Call it before report_create with the same scope arguments: a list of item ids, OR one
        phase, OR a list of phase ids (phases), OR every phase (all_phases true), and the same
        finding flags. It states the scope's risk level, then one line per highlight, most
        severe first: its id, severity, Drystone's text and its evidence. Your main findings
        each name the highlight ids they rest on, as {"highlights": [id], "text": ...}; the
        highlight ids are kept for traceability and not shown; cite nothing yourself. Word each
        finding as a general category of what its highlights show, with no names, counts or days.
        Write only what the data
        shows. Every provisional proposal of medium severity or higher must be named by one
        main finding. The closing gives the overall risk judgement and how the recommended
        measures can reduce it; it never states that the report is a draft or a compliance
        verdict. Nothing is written.
        """
        language = project_language(slug, root)
        blocked = _text(language, "failed", reason="privacy gate")
        try:
            found = await scope_highlights(
                slug,
                root,
                items=items,
                phase=phase,
                phases=phases,
                all_phases=all_phases,
                filters=filters,
                include_findings=include_findings,
                include_proposals=include_proposals,
                include_unconfirmed=include_unconfirmed,
            )
        except ReportError as exc:
            return _gated(_text(language, "failed", reason=str(exc)), blocked)
        level = engine_text(f"report.summary.level.{risk_level(found)}", language)
        risk = _text(language, "risk", level=level)
        if not found:
            return f"{_text(language, 'highlights_none')}\n{risk}"
        lines = [_text(language, "highlights"), risk]
        lines.extend(
            f"- {h.id} | {h.severity} | {h.text} | "
            f"{', '.join(short_citation(c) for c in h.citations)}"
            for h in found
        )
        # Names are withheld as the phase reads withhold them (no detail option here): the
        # highlights carry names and customer ARNs only as [name N] placeholders.
        names = await asyncio.to_thread(_current_names, project_dir(slug, base=root))
        text = "\n".join(_withhold_rendered_names(sanitize_text(line), names) for line in lines)
        return _gated(text, blocked)

    @server.tool(name="report_list", structured_output=False)
    async def report_list() -> str:
        """List the project's reports with their state: current, outdated or unknown.

        Outdated: facts or the logbook changed since the report was created, or a newer
        snapshot exists. Unknown: the report's sidecar is missing or unreadable. Read only.
        """
        language = project_language(slug, root)
        listed = await list_reports_async(slug, root)
        if not listed:
            return _text(language, "empty")
        lines = [_text(language, "list_header", count=len(listed))]
        for report in listed:
            state = _text(language, f"state.{report.state}")
            if report.date is None:
                lines.append(f"- {report.name} | {state}")
                continue
            flag = f" | {_text(language, 'masked')}" if report.masked else ""
            lines.append(
                f"- {report.name} | {report.date} | {report.scope} | "
                f"{_text(language, 'snapshot')}: {report.snapshot_id or '-'} | {state}{flag}"
            )
        text = "\n".join(sanitize_text(line) for line in lines)
        return _gated(text, _text(language, "failed", reason="privacy gate"))
