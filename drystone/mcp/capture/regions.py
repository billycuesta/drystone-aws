"""Reserve inventory scope decisions for the auditor on both MCP protocols."""

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, Field

from drystone.ai.safety import credential_gate
from drystone.cli import actions
from drystone.cli.project_snapshot import (
    record_scope_decision,
    validate_region_selection,
    verify_project_account,
)
from drystone.mcp.capture.jobs import InventoryResult, Job, JobStore
from drystone.mcp.confirm import (
    accepted_reply,
    ask_confirmation,
    confirmation_reference,
    confirmation_value,
    decision_form,
    explicitly_authorized,
    non_acceptance_message,
    protect_confirmation,
    unauthorized_message,
)
from drystone.mcp.i18n import engine_text, inventory_resource_type
from drystone.project.models import ProjectModel, resolve_project_language
from drystone.project.store import load_project, project_dir

_TOOL = "snapshot_regions_confirm"
_STALE = "Inventory or scope changed; request confirmation again."
_UNAVAILABLE = "Inventory region confirmation is unavailable."
_INVALID = "Invalid region selection; choose one or more available AWS regions."


class _RegionReply(BaseModel):
    regions: str


@dataclass(frozen=True)
class _Decision:
    store: JobStore
    job: Job
    project: ProjectModel
    proposal: str
    selection: str


def _scope(project: ProjectModel) -> tuple:
    return project.account_id, project.partition, project.profile, project.regions


def _region_reference(decision: _Decision) -> str:
    return confirmation_reference(
        _TOOL,
        decision.job.model_dump_json(),
        repr(_scope(decision.project)),
        decision.selection,
    )


def region_reason_lines(result: InventoryResult, language: str) -> list[str]:
    lines = []
    for region in result.proposed_regions:
        reason = result.region_reasons.get(region)
        if reason is None:
            continue
        parts = []
        if reason.resource_count is not None:
            resources = engine_text(
                "regions.reason.resources", language, count=reason.resource_count
            )
            if reason.main_types:
                types = ", ".join(
                    inventory_resource_type(key, language) for key in reason.main_types
                )
                resources += f" ({types})"
            parts.append(resources)
        if reason.previously_confirmed:
            parts.append(engine_text("regions.reason.previous", language))
        if parts:
            lines.append(f"  {region}: {'; '.join(parts)}")
    return lines


def register_region_confirmation(
    server: MCPServer, slug: str, root: Path, factory: actions.SessionFactory
) -> None:
    protect_confirmation(server, _TOOL, stale=_STALE)

    def prepare(ctx: Context, regions: list[str] | None) -> _Decision | str:
        try:
            store = JobStore(project_dir(slug, base=root))
            job = store.latest()
            if job is None or job.kind != "inventory" or job.status != "awaiting_regions":
                return (
                    _STALE if ctx.request_state else "No inventory is awaiting region confirmation."
                )
            project = load_project(slug, base=root)
            if project.imported:
                return engine_text(
                    "transfer.imported_project", resolve_project_language(project.language)
                )
        except (OSError, ValueError):
            return _UNAVAILABLE
        if not isinstance(job.result, InventoryResult):
            return _UNAVAILABLE
        if job.result.account_id != project.account_id:
            return _STALE
        try:
            proposal = ", ".join(job.result.proposed_regions)
            if proposal:
                proposal = ", ".join(actions.parse_regions(proposal))
            selection = (
                proposal
                if regions is None
                else ", ".join(actions.parse_regions(", ".join(regions)))
            )
        except ValueError:
            return _INVALID
        return _Decision(store, job, project, proposal, selection)

    async def confirmation(
        decision: Annotated[_Decision | str, Resolve(prepare)],
    ) -> Elicit[_RegionReply] | None:
        if isinstance(decision, str) or not isinstance(decision.job.result, InventoryResult):
            return None
        reference = _region_reference(decision)
        language = resolve_project_language(decision.project.language)
        empty = engine_text("regions.none", language)
        proposal = confirmation_value(decision.proposal or empty)
        selection = confirmation_value(decision.selection or empty)
        message = "\n".join(
            (
                engine_text("regions.question", language),
                f"{engine_text('regions.proposed', language)}: {proposal}",
                *region_reason_lines(decision.job.result, language),
                f"{engine_text('regions.selection', language)}: {selection}",
                f"{engine_text('reference', language)}: {reference}",
            )
        )
        form = decision_form(
            "ConfirmInventoryRegions",
            _RegionReply,
            language,
            expected_reference=reference,
            config={"title": engine_text("regions.form", language)},
            regions=(
                str,
                Field(
                    default=decision.selection,
                    title=engine_text("regions.field", language),
                    description=engine_text("regions.description", language),
                ),
            ),
        )
        return ask_confirmation(message, form)

    def matches(decision: _Decision) -> bool:
        return decision.store.latest_locked() == decision.job and _scope(
            load_project(slug, base=root)
        ) == _scope(decision.project)

    def save(decision: _Decision, response: _RegionReply) -> str:
        if decision.project.imported:
            return engine_text(
                "transfer.imported_project", resolve_project_language(decision.project.language)
            )
        proposal = decision.job.result
        if not isinstance(proposal, InventoryResult):
            return _UNAVAILABLE
        with decision.store.locked():
            if not matches(decision):
                return _STALE
        try:
            session, identity = verify_project_account(factory, decision.project)
        except Exception:  # noqa: BLE001 - never expose provider or mismatch details
            return "Account could not be verified; region scope was not changed."
        try:
            selected = actions.parse_regions(response.regions)
            selected, disabled = validate_region_selection(session, identity, proposal, selected)
        except ValueError:
            return _INVALID
        if disabled:
            return "Selected regions are not enabled in the account; region scope was not changed."
        with decision.store.locked():
            if not matches(decision):
                return _STALE
            record_scope_decision(decision.project, proposal.proposed_regions, selected, base=root)
            decision.store.finish(decision.job.id, "completed", confirmed_regions=selected)
        return "Confirmed region scope was recorded and saved."

    @server.tool(structured_output=False)
    def snapshot_regions_confirm(
        decision: Annotated[_Decision | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_RegionReply], Resolve(confirmation)],
        regions: list[str] | None = None,
    ) -> str:
        """Ask the auditor to confirm or edit the latest inventory's AWS region scope."""
        if isinstance(decision, str):
            result = decision
        else:
            response = accepted_reply(reply)
            if not explicitly_authorized(response, _region_reference(decision)):
                result = (
                    non_acceptance_message(reply) if response is None else unauthorized_message()
                )
            else:
                try:
                    result = save(decision, response)
                except (OSError, ValueError):
                    result = "Could not finish recording the region scope; check project state."
        credential_gate(result)
        return result
