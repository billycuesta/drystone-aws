"""Project-scoped, read-only live AWS command tool."""

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated
from uuid import uuid4

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, Resolve
from pydantic import BaseModel, ConfigDict, Field

from drystone.ai.safety import CredentialLeakError
from drystone.cli import actions
from drystone.cli.project_snapshot import ProjectAccountMismatch, verify_project_account
from drystone.live import (
    MODEL_OUTPUT_CAP,
    AwsCommandError,
    classify,
    model_view,
    parse_aws_command,
    run_aws,
)
from drystone.live.approval import approval_command
from drystone.logbook.models import LogbookError
from drystone.mcp.confirm import (
    CONFIRMATION_REQUIRED,
    accepted_reply,
    ask_confirmation,
    confirmation_reference,
    decision_form,
    explicitly_authorized,
    non_acceptance_message,
    protect_confirmation,
    unauthorized_message,
)
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _safe_text
from drystone.privacy.account_aliases import mask_tool_accounts
from drystone.privacy.gate import PrivacyLeakError, model_gate
from drystone.project.models import ProjectModel, resolve_project_language
from drystone.project.store import ProjectError, load_project, project_dir


class _ApproveRead(BaseModel):
    """Base of the approval dialog: no model-supplied free text, and the decision is explicit."""

    model_config = ConfigDict(extra="forbid")


@dataclass(frozen=True)
class _Read:
    argv: tuple[str, ...]
    preview: str
    reads_customer_data: bool
    project: ProjectModel
    generation: str


def _has_shell_syntax(command: str) -> bool:
    """Reject shell operators without rejecting quoted AWS arguments such as queries."""
    quote = ""
    characters = iter(command)
    for char in characters:
        if char == "\\" and quote != "'":
            next(characters, None)
        elif quote:
            if char == quote:
                quote = ""
            elif quote == '"' and char in "$`":
                return True
        elif char in "'\"":
            quote = char
        elif char in "|&;()<>$`":
            return True
    return False


def _scope(project: ProjectModel) -> tuple[str, ...]:
    return (
        project.account_id,
        project.profile or "",
        project.partition,
        project.created_at.isoformat(),
    )


def _run_read(root: Path, slug: str, read: _Read) -> str:
    try:
        project = load_project(slug, base=root)
        directory = project_dir(slug, base=root)
    except ProjectError:
        return CONFIRMATION_REQUIRED
    if project.imported:
        return engine_text("transfer.imported_project", resolve_project_language(project.language))
    if _scope(project) != _scope(read.project):
        return CONFIRMATION_REQUIRED

    try:
        verified = verify_project_account(actions.boto3_session, project)
    except ProjectAccountMismatch:
        return "AWS command refused: account mismatch with the saved project"
    except Exception:  # noqa: BLE001 - provider failures must not expose credentials or paths
        return "AWS command refused: could not verify the project account"

    try:
        # The exact project passed to the runner above was already verified by STS.
        run = run_aws(directory, project, read.argv, verify_account=lambda: verified)
    except (AwsCommandError, OSError, LogbookError):
        return "AWS command result unavailable: could not execute or record the live read"

    # The engine generates this project-relative path from a timestamp and random ID,
    # not from account data. Its random suffix can happen to be twelve digits.
    citation = f"[[file:{run.artifact_path}]]"
    model_gate(citation)
    withheld = "AWS command output withheld by the privacy gate."
    try:
        view = _safe_text(
            mask_tool_accounts(
                model_view(run),
                directory,
                project.account_id,
                resolve_project_language(project.language),
            )
        )
        # Applying privacy placeholders can expand the engine's bounded view.
        if len(view) > MODEL_OUTPUT_CAP + 256:
            view = withheld
    except (CredentialLeakError, PrivacyLeakError):
        view = withheld
    return f"{view}\n{citation}"


def _live_reference(prepared: _Read) -> str:
    return confirmation_reference(prepared.generation, *_scope(prepared.project))


def register_live_tool(server: MCPServer, slug: str, root: Path) -> None:
    protect_confirmation(server, "aws_run")
    generation = uuid4().hex

    def prepare(command: str) -> _Read | str:
        try:
            argv = parse_aws_command(command)
        except AwsCommandError as exc:
            return f"AWS command refused: {exc}"
        if _has_shell_syntax(command):
            return "AWS command refused: shell syntax is not allowed"
        flags = classify(argv)
        if flags.modifies_account:
            return "AWS command refused: this tool is read-only"
        try:
            preview = approval_command(argv)
            model_gate(preview)
        except (ValueError, PrivacyLeakError):
            # Never redact or truncate a command the auditor must approve exactly.
            return "AWS command refused: cannot safely show the exact command for approval"
        if "drystone-untrusted" in preview.lower():
            return "AWS command refused: cannot safely show the exact command for approval"
        try:
            project = load_project(slug, base=root)
        except ProjectError:
            return "AWS command refused: project is unavailable"
        if project.imported:
            return engine_text(
                "transfer.imported_project", resolve_project_language(project.language)
            )
        if not project.profile:
            return "AWS command refused: project has no AWS profile configured"
        return _Read(argv, preview, flags.reads_customer_data, project, generation)

    async def confirmation(
        prepared: Annotated[_Read | str, Resolve(prepare)],
    ) -> Elicit[_ApproveRead] | None:
        if isinstance(prepared, str):
            return None
        language = resolve_project_language(prepared.project.language)
        warning = engine_text("live.warning", language) if prepared.reads_customer_data else ""
        reference = _live_reference(prepared)
        message = engine_text(
            "live.question",
            language,
            warning=warning,
            reference=reference,
            command=prepared.preview,
        )
        form = decision_form(
            "ApproveLiveRead",
            _ApproveRead,
            language,
            expected_reference=reference,
            client_data_warning=(
                str | None,
                Field(
                    default=None,
                    title=engine_text("live.schema_warning_title", language),
                    description=engine_text("live.schema_warning_description", language),
                ),
            ),
        )
        return ask_confirmation(message, form)

    @server.tool(structured_output=False)
    async def aws_run(
        command: str,
        prepared: Annotated[_Read | str, Resolve(prepare)],
        reply: Annotated[ElicitationResult[_ApproveRead], Resolve(confirmation)],
    ) -> str:
        """Run one read-only AWS CLI command only after the auditor confirms it."""
        nonlocal generation
        approval = accepted_reply(reply)
        if isinstance(prepared, str):
            try:
                return _safe_text(prepared)
            except (CredentialLeakError, PrivacyLeakError):
                return "AWS command refused: details withheld by the privacy gate."
        if prepared.generation != generation:
            return CONFIRMATION_REQUIRED
        # Consume the decision before awaiting any work. An echoed modern requestState
        # can be replayed, but its question no longer matches after this decision.
        generation = uuid4().hex
        if not explicitly_authorized(approval, _live_reference(prepared)):
            return non_acceptance_message(reply) if approval is None else unauthorized_message()
        return await asyncio.to_thread(_run_read, root, slug, prepared)
