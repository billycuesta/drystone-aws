"""Read-only MCP tools scoped to a single saved audit project."""

from contextlib import ExitStack, suppress
from pathlib import Path

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.mcpserver import MCPServer
from mcp.server.request_state import RequestStateSecurity
from mcp.types import CallToolResult, TextContent

from drystone.ai.safety import CredentialLeakError
from drystone.cli.project_snapshot import snapshot_summary
from drystone.cli.projects import project_text
from drystone.core.errors import UserError
from drystone.logbook.store import LogbookView, read_logbook
from drystone.mcp.audit_identity import (
    NO_RECORDED_IDENTITY,
    collecting_identity,
    resolve_audit_identity,
)
from drystone.mcp.auto_items import try_address_identity
from drystone.mcp.capture import register_capture_tools
from drystone.mcp.closure import register_phase_reopen
from drystone.mcp.confirm import CONFIRMATION_TTL, explain_confirmation_expiry
from drystone.mcp.creation import CREATION_TOOLS, register_creation_tools
from drystone.mcp.diagram_tools import register_diagram_tools
from drystone.mcp.findings import register_confirmation_tools, register_finding_edit
from drystone.mcp.framework import register_framework_tools
from drystone.mcp.i18n import engine_text
from drystone.mcp.live import register_live_tool
from drystone.mcp.logbook_tool import register_logbook_tool
from drystone.mcp.network_path import register_network_path
from drystone.mcp.phase_review import register_phase_review
from drystone.mcp.reading import (
    _last_closure_line,
    _phase_status_label,
    _safe_text,
    _wrapped,
    register_reading_tools,
)
from drystone.mcp.relations import register_relation_tools
from drystone.mcp.report_tools import register_report_tools
from drystone.mcp.ui_state import refresh_after_tool_call, refresh_ui_state
from drystone.mcp.whole_run import register_whole_run
from drystone.phases.loader import get_phase, get_phase_title, list_phases
from drystone.phases.models import Phase
from drystone.phases.progress import (
    PhaseSummary,
    phase_status,
    phases_with_later_evidence,
    summarize_phase,
)
from drystone.privacy.gate import PrivacyLeakError, model_gate
from drystone.project.models import resolve_project_language, slugify
from drystone.project.session import ProjectInUseError, session_lock
from drystone.project.snapshots import current_snapshot
from drystone.project.store import (
    ProjectError,
    ProjectPathError,
    load_project,
    project_dir,
    projects_dir,
)

_STATUS_FIELD_LIMIT = 1024
_ANSWER_LANGUAGE = (
    "Answer in the language of the user's question, even when the project language differs. "
    "The project language applies only to Drystone's own texts, such as tool results and notices."
)


def serve_project(
    slug: str, base: Path | None = None, *, pending: bool = False, name: str | None = None
) -> None:
    """Serve the project over stdio with a lock held until the session ends."""
    root = projects_dir(base).absolute()
    with ExitStack() as stack:
        locked = False

        def lock_project(*, allow_missing: bool = False) -> None:
            nonlocal locked
            if locked:
                return
            try:
                directory = project_dir(slug, base=root)
            except ProjectPathError as exc:
                if allow_missing and exc.reason == "missing":
                    return
                raise
            try:
                stack.enter_context(session_lock(directory))
            except OSError as exc:
                language = resolve_project_language()
                with suppress(ProjectError, OSError):
                    language = resolve_project_language(load_project(slug, base=root).language)
                key = "in_use" if isinstance(exc, ProjectInUseError) else "unavailable"
                raise UserError(project_text(key, language)) from exc
            locked = True

        async def lock_pending_project(
            ctx: ServerRequestContext, call_next: CallNext
        ) -> HandlerResult:
            if ctx.method != "tools/call":
                return await call_next(ctx)
            lock_project(allow_missing=True)
            result = await call_next(ctx)
            # A pending session has no directory initially. Bind to the newly created
            # project before refreshing its UI state or returning the creation result.
            lock_project(allow_missing=True)
            return result

        if not pending:
            lock_project()
        server = build_server(slug, base=root, pending=pending, name=name)
        if pending:
            lock_project(allow_missing=True)
            server.middleware.append(lock_pending_project)
        server.run(transport="stdio")


def _safe_field(text: str, *, account_id: str | None = None, fallback: str = "[redacted]") -> str:
    try:
        masked = " ".join(_safe_text(text, account_id=account_id).splitlines())
    except (CredentialLeakError, PrivacyLeakError):
        return fallback
    if len(masked) > _STATUS_FIELD_LIMIT:
        return masked[: _STATUS_FIELD_LIMIT - 1] + "…"
    return masked


def _active_phase_summary(
    directory: Path, phase_id: str | None, logbook: LogbookView, phases: tuple[Phase, ...]
) -> PhaseSummary | None:
    if phase_id is None or not any(phase.id == phase_id for phase in phases):
        return None
    try:
        snapshot = current_snapshot(directory)
        snapshot = {} if snapshot is None else snapshot
    except (OSError, ValueError):
        # Let the progress engine account for an unreadable snapshot when validating claims.
        snapshot = None
    return summarize_phase(
        phase_id, logbook, directory, phases=phases, current_snapshot_view=snapshot
    )


def build_server(
    slug: str, base: Path | None = None, *, pending: bool = False, name: str | None = None
) -> MCPServer:
    """Create a local MCP server for the given project slug."""
    root = projects_dir(base).absolute()
    security = RequestStateSecurity.ephemeral(ttl=CONFIRMATION_TTL)

    def confirmation_language() -> str:
        try:
            project = load_project(slug, base=root)
        except ProjectError:
            return resolve_project_language()
        return resolve_project_language(project.language)

    async def require_project(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        tool = (ctx.params or {}).get("name")
        if ctx.method == "tools/call" and isinstance(tool, str) and tool not in CREATION_TOOLS:
            try:
                load_project(slug, base=root)
            except ProjectError:
                message = "Project not created yet; use project_create"
                model_gate(message)
                return CallToolResult(content=[TextContent(type="text", text=message)])
        return await call_next(ctx)

    if pending:
        name = slug if name is None else name
        try:
            expected_slug = slugify(name)
        except ValueError:
            raise ProjectError("invalid project slug") from None
        if expected_slug != slug:
            raise ProjectError("invalid project slug or mismatched project name")
        if root.is_symlink():
            raise ProjectError("projects directory must not be a symlink")
    else:
        load_project(slug, base=root)  # Refuse invalid projects before opening the transport.
        try_address_identity(root / slug)
        refresh_ui_state(root / slug)

    server = MCPServer("drystone", instructions=_ANSWER_LANGUAGE, request_state_security=security)
    explain_confirmation_expiry(server, security, language=confirmation_language)
    if pending:
        server.middleware.append(require_project)
        register_creation_tools(server, slug, root, name, safe_field=_safe_field)

    @server.tool(structured_output=False)
    def project_status() -> str:
        """Read project scope, snapshot, and active progress or catalog phase states."""
        project = load_project(slug, base=root)
        directory = project_dir(slug, base=root)
        snapshot_line, _ = snapshot_summary(directory)
        snapshot_line = _safe_field(
            snapshot_line,
            account_id=project.account_id,
            fallback="Snapshot: [redacted]",
        )
        regions = _safe_field(", ".join(project.regions) or "none")
        logbook = read_logbook(directory)
        identity = resolve_audit_identity(directory, project, logbook=logbook)
        identity_line = NO_RECORDED_IDENTITY
        cited = identity.token if identity is not None else None
        if identity is not None:
            arn = _safe_field(identity.arn, account_id=project.account_id)
            identity_line = f"Audit identity: {arn} — {identity.verification} ({identity.source})."
        else:
            collecting = collecting_identity(directory, project, logbook=logbook)
            if collecting is not None:
                arn = _safe_field(collecting.arn, account_id=project.account_id)
                identity_line = (
                    f"Collecting identity (sealed manifest): {arn} — "
                    "not yet recorded as the audit identity."
                )
                cited = collecting.token
        phases = tuple(get_phase(info.id) for info in list_phases() if info.available)
        summary = _active_phase_summary(directory, project.active_phase, logbook, phases)
        other_marks = phases_with_later_evidence(
            directory, logbook, phases=tuple(p for p in phases if p.id != project.active_phase)
        )
        name = _safe_field(project.name, account_id=project.account_id)
        lines = [
            f"Project: {name}",
            f"Account: {project.account_id}",
            f"Regions: {regions}",
            snapshot_line,
            identity_line,
            f"Active phase: {project.active_phase or 'none'}",
        ]
        if project.imported:
            lines.append(
                engine_text("transfer.imported_status", resolve_project_language(project.language))
            )
        if summary is None:
            pending = "phase unavailable" if project.active_phase else "none"
        else:
            pending = _safe_field(", ".join(summary.required_open) or "none")
            lines.append(f"Active phase status: {_phase_status_label(summary)}")
            if summary.last_closure is not None:
                lines.append(_safe_field(_last_closure_line(summary.last_closure)))
        if project.active_phase is None:
            language = resolve_project_language(project.language)
            lines.append(engine_text("phase.catalog", language))
            for phase in phases:
                title = get_phase_title(phase.id, language)
                state = phase_status(phase.id, logbook, phases=phases)
                lines.append(
                    f"{phase.id}: {title} — {engine_text(f'phase.state.{state}', language)}"
                )
        if other_marks:
            lines.append(f"Phases with later evidence: {_safe_field(', '.join(other_marks))}")
        lines.append(f"Required items pending: {pending}")
        body = _wrapped("project status", "\n".join(lines), account_id=project.account_id)
        return f"{body}\n{cited}" if cited is not None else body

    register_confirmation_tools(server, slug, root, safe_field=_safe_field)
    framework_workflow = register_framework_tools(server, slug, root)
    register_finding_edit(server, slug, root, safe_field=_safe_field)
    register_reading_tools(server, slug, root)
    register_network_path(server, slug, root)
    register_report_tools(server, slug, root)
    register_diagram_tools(server, slug, root)
    register_phase_reopen(server, slug, root)
    register_phase_review(server, slug, root, framework_workflow)
    register_whole_run(server, slug, root)
    register_relation_tools(server, slug, root)
    register_logbook_tool(server, slug, root)
    register_capture_tools(server, slug, root)
    register_live_tool(server, slug, root)
    server.middleware.append(refresh_after_tool_call(root / slug))
    return server
